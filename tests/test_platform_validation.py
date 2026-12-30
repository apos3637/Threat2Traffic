"""Exercise standalone JSON validation without a real provider, VM or network."""

import asyncio
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, Mock, call

import pytest

from Task2.iac.adapter import PlatformAdapter
from Task2.iac.environment import terraform_env
from Task2.validators.semantic_validator import SemanticValidator
from Task2.validators.syntax_validator import SyntaxValidator, TerraformBundle, TerraformValidator


@pytest.fixture
def bundle_files(tmp_path):
    adapter = Mock(spec=PlatformAdapter)
    adapter.name, adapter.version = "fixture", 1
    adapter.validate_iac.return_value = {"expected": 2}
    adapter.parameters.return_value = {"count": 2}
    adapter.terraform_env.return_value = {}
    for name, obj in {
        "platform.json": {"name": "fixture", "version": 1},
        "inputs.json": {"limit": 3},
        "requirements.json": {"size": 2},
        "main.tf.json": {"variable": {"count": {"type": "number"}}},
        "terraform.tfvars.json": {"count": 2},
    }.items():
        (tmp_path / name).write_bytes(json.dumps(obj, indent=2).replace("\n", "\r\n").encode())
    return tmp_path / "main.tf.json", adapter


def test_both_tiers_use_reviewed_snapshot_and_explicit_environment(bundle_files, monkeypatch):
    path, adapter = bundle_files
    adapter.terraform_env.return_value = {"FIXTURE_TOKEN": "adapter-only"}
    monkeypatch.setenv("TF_CLI_ARGS_plan", "-unexpected")
    monkeypatch.setenv("INHERITED_SECRET", "must-not-be-copied")
    original = path.read_bytes()
    bundle = TerraformBundle(path, adapter)
    assert adapter.method_calls == [
        call.check_design({"size": 2}, {"limit": 3}),
        call.validate_iac(json.loads(original), {"size": 2}, {"limit": 3}),
        call.parameters({"size": 2}, {"limit": 3}),
    ]

    # A later edit to the source directory must not change either staged copy.
    path.write_text('{"unapproved": true}')
    (path.parent / "terraform.tfvars.json").write_text('{"count": 99}')
    (path.parent / "extra.auto.tfvars").write_text("count = 42")
    commands, directories = [], set()

    async def launch(binary, command, *args, cwd, env, **kwargs):
        folder = Path(cwd)
        directories.add(folder)
        commands.append(command)
        assert folder != path.parent
        assert env == {"HOME": cwd, "PATH": os.defpath, "CHECKPOINT_DISABLE": "1",
                       "TF_IN_AUTOMATION": "1", "FIXTURE_TOKEN": "adapter-only"}
        assert (folder / "main.tf.json").read_bytes() == original
        expected = {"main.tf.json"}
        if len(directories) == 2:
            expected.add("terraform.tfvars.json")
            assert json.loads((folder / "terraform.tfvars.json").read_text()) == {"count": 2}
        assert {item.name for item in folder.iterdir()} == expected
        if command == "init":
            assert "-backend=false" in args
        if command == "plan":
            assert "-out=lab.plan" in args
        if command == "show":
            assert args == ("-json", "lab.plan")
        outputs = {"validate": b'{"valid":true}', "show": b'{"observed":2}'}
        return Mock(returncode=0, communicate=AsyncMock(return_value=(outputs.get(command, b""), b"")))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", launch)
    for validator in (SyntaxValidator(), SemanticValidator()):
        result = asyncio.run(validator.validate(bundle))
        assert result.valid, result.feedback
    assert commands == ["init", "validate", "init", "plan", "show"]
    assert len(directories) == 2 and all(not path.exists() for path in directories)
    adapter.check_plan.assert_called_once_with({"observed": 2}, {"expected": 2})


@pytest.mark.parametrize("identity", [
    {"name": "other", "version": 1}, {"name": "fixture", "version": 2},
    {"name": "fixture", "version": True}, {"name": "fixture"}, {},
])
def test_platform_mismatch_precedes_adapter_hooks(bundle_files, identity):
    path, adapter = bundle_files
    (path.parent / "platform.json").write_text(json.dumps(identity))
    with pytest.raises(ValueError, match="platform.json.*--platform"):
        TerraformBundle(path, adapter)
    assert not adapter.method_calls


@pytest.mark.parametrize("hook", ["check_design", "validate_iac"])
def test_adapter_rejection_stops_before_parameters(bundle_files, hook):
    path, adapter = bundle_files
    getattr(adapter, hook).side_effect = ValueError("policy rejected")
    with pytest.raises(ValueError, match="policy rejected"):
        TerraformBundle(path, adapter)
    adapter.parameters.assert_not_called()


def test_adapter_can_reject_a_successful_terraform_plan(bundle_files, monkeypatch):
    path, adapter = bundle_files
    adapter.check_plan.side_effect = ValueError("unexpected planned values")
    run = AsyncMock(return_value={"returncode": 0, "stdout": '{"observed":3}', "stderr": ""})
    monkeypatch.setattr(TerraformValidator, "_run_command", run)
    result = asyncio.run(SemanticValidator().validate(TerraformBundle(path, adapter)))
    assert not result.valid and "unexpected planned values" in result.feedback
    adapter.check_plan.assert_called_once_with({"observed": 3}, {"expected": 2})


def test_ambiguous_plan_never_reaches_adapter(bundle_files, monkeypatch):
    path, adapter = bundle_files
    run = AsyncMock(return_value={"returncode": 0, "stdout": '{"value":3,"value":2}', "stderr": ""})
    monkeypatch.setattr(TerraformValidator, "_run_command", run)
    result = asyncio.run(SemanticValidator().validate(TerraformBundle(path, adapter)))
    assert not result.valid and "Duplicate JSON key" in result.feedback
    adapter.check_plan.assert_not_called()


def test_invalid_environment_stops_before_init(bundle_files, monkeypatch):
    path, adapter = bundle_files
    adapter.terraform_env.return_value = {"TF_CLI_ARGS_init": "-backend=true"}
    launch = AsyncMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", launch)
    result = asyncio.run(SyntaxValidator().validate(TerraformBundle(path, adapter)))
    assert not result.valid and "isolation" in result.feedback
    launch.assert_not_called()


@pytest.mark.parametrize("key", [
    "PATH", "HOME", "TF_CLI_ARGS_plan", "tf_var_count", "TERRAFORM_CONFIG",
    "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "BAD=KEY",
])
def test_adapter_cannot_override_isolation(key):
    adapter = Mock(spec=PlatformAdapter)
    adapter.terraform_env.return_value = {key: "do-not-log"}
    with pytest.raises(ValueError) as error:
        terraform_env(adapter)
    assert "do-not-log" not in str(error.value)
