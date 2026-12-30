"""Offline registry and CLI checks. No model, Terraform, or guest is started."""

import json
import sys
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from Task2 import cli, platforms
from Task2.iac import registry, spec
from Task2.iac.adapter import PlatformAdapter


class Example(PlatformAdapter):
    name = "test-host"

    def unused(self, *args, **kwargs):
        pytest.fail("Loading an adapter must not invoke its platform hooks")

    load_profile = build_inputs = check_design = parameters = validate_iac = check_plan = unused


def install(monkeypatch, *names):
    entries = [SimpleNamespace(name=name, load=Mock(return_value=Example)) for name in names]

    def entry_points(*, group):
        assert group == "threat2traffic.platforms"
        return entries

    monkeypatch.setattr(metadata, "entry_points", entry_points)
    return entries


def run_json(monkeypatch, capsys, *args, code=0):
    monkeypatch.setattr(sys, "argv", ["cli", *args, "--json"])
    if code:
        with pytest.raises(SystemExit) as exc:
            cli.cli_main()
        assert exc.value.code == code
    else:
        cli.cli_main()
    return json.loads(capsys.readouterr().out)


def test_list_is_sorted_and_does_not_import_adapters(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(platforms, "__path__", [str(tmp_path)])
    for name in ("local", "_private"):
        (tmp_path / f"{name}.py").write_text("raise AssertionError('eagerly imported')")
    external, = install(monkeypatch, "external")
    assert run_json(monkeypatch, capsys, "platforms") == {"platforms": ["external", "local"]}
    monkeypatch.setattr(sys, "argv", ["cli", "platforms"])
    cli.cli_main()
    assert capsys.readouterr().out.splitlines() == ["external", "local"]
    external.load.assert_not_called()


def test_load_imports_only_the_selected_registration(monkeypatch):
    selected, other = install(monkeypatch, Example.name, "other")
    assert registry.load_adapter("qemu").name == "qemu"
    selected.load.assert_not_called()
    assert isinstance(registry.load_adapter(Example.name), Example)
    selected.load.assert_called_once_with()
    other.load.assert_not_called()


@pytest.mark.parametrize("name", ["", "../os", "os.path", "os:system", "_private", "QEMU", "a b", "1a"])
def test_invalid_names_are_rejected_before_import(monkeypatch, name):
    monkeypatch.setattr(registry, "import_module", pytest.fail)
    entry, = install(monkeypatch, name)
    with pytest.raises(ValueError, match="Invalid platform"):
        registry.load_adapter(name)
    with pytest.raises(ValueError, match="Invalid platform"):
        registry.list_platforms()
    entry.load.assert_not_called()


@pytest.mark.parametrize("names", [("qemu",), ("duplicate", "duplicate")])
def test_conflicting_registrations_fail_without_loading(monkeypatch, capsys, names):
    entries = install(monkeypatch, *names)
    result = run_json(monkeypatch, capsys, "platforms", code=1)
    assert result["status"] == "failed" and "Duplicate" in result["error"]
    with pytest.raises(ValueError, match="Duplicate"):
        registry.load_adapter(names[0])
    for entry in entries:
        entry.load.assert_not_called()


@pytest.mark.parametrize("wrong", [object, Example(), lambda: Example()])
def test_plugins_must_export_an_adapter_class(monkeypatch, wrong):
    entry, = install(monkeypatch, Example.name)
    entry.load.return_value = wrong
    with pytest.raises(TypeError, match="PlatformAdapter"):
        registry.load_adapter(Example.name)


def test_adapter_identity_must_match_its_registration(monkeypatch):
    install(monkeypatch, "mismatch")
    with pytest.raises(ValueError, match="test-host"):
        registry.load_adapter("mismatch")


@pytest.fixture
def pipeline(monkeypatch, tmp_path):
    from Task2.iac import pipeline

    factory = Mock()
    factory.return_value.generate.return_value = tmp_path
    factory.return_value.terraform.return_value = {"status": "planned", "directory": str(tmp_path)}
    monkeypatch.setattr(pipeline, "Pipeline", factory)
    return factory


@pytest.mark.parametrize("command", [("iac", "--platform", "qemu"), ("qemu-iac",)])
def test_alias_uses_same_pipeline_and_defaults(monkeypatch, capsys, pipeline, tmp_path, command):
    install(monkeypatch)
    result = run_json(monkeypatch, capsys, *command, "--profile", "local.yaml", "--report", "report.json")
    assert result == {"status": "planned", "directory": str(tmp_path)}
    assert pipeline.call_args.args[0].name == "qemu"
    pipeline.return_value.generate.assert_called_once_with(
        Path("local.yaml"), file_hash=None, report_path=Path("report.json"), spec=None,
        backend="codex", replay=None, analysis_dir=None,
    )
    pipeline.return_value.terraform.assert_called_once_with(tmp_path, apply=False)


def test_selected_external_adapter_reuses_analysis(monkeypatch, capsys, pipeline, tmp_path):
    install(monkeypatch, Example.name)
    run_json(monkeypatch, capsys, "iac", "--platform", Example.name, "--analysis", "prior",
             "--profile", "platform.json", "--apply")
    assert isinstance(pipeline.call_args.args[0], Example)
    pipeline.return_value.generate.assert_called_once_with(
        Path("platform.json"), file_hash=None, report_path=None, spec=None,
        backend="codex", replay=None, analysis_dir=Path("prior"),
    )
    pipeline.return_value.terraform.assert_called_once_with(tmp_path, apply=True)


def test_spec_loader_preserves_task1_metadata(tmp_path):
    assert cli.load_spec_from_file is spec.load_spec_from_file
    original = cli.load_spec_from_file(Path("tests/fixtures/linux-arm64.spec.json"))
    original.analysis_duration_seconds = 5.4
    path = tmp_path / "task1-spec.json"
    original.save(str(path))
    assert spec.load_spec_from_file(path).to_dict() == original.to_dict()


def test_failure_json_includes_directory_and_excludes_logs(monkeypatch, capsys, pipeline, tmp_path):
    install(monkeypatch, Example.name)

    def fail(folder, *, apply):
        print("adapter diagnostics")
        raise RuntimeError("plan failed")

    pipeline.return_value.terraform.side_effect = fail
    result = run_json(monkeypatch, capsys, "iac", "--platform", Example.name, "--profile", "local",
                      "--spec", "tests/fixtures/linux-arm64.spec.json", code=1)
    assert pipeline.return_value.generate.call_args.kwargs["spec"].os_requirements.family.value == "linux"
    assert result == {"status": "failed", "error": "plan failed", "directory": str(tmp_path)}


def test_unknown_platform_does_not_read_the_spec(monkeypatch, capsys, pipeline):
    install(monkeypatch)
    result = run_json(monkeypatch, capsys, "iac", "--platform", "unknown", "--profile", "local",
                      "--spec", "missing.json", code=1)
    assert result["status"] == "failed" and "Unknown platform" in result["error"]
    pipeline.assert_not_called()


@pytest.mark.parametrize("args", [
    ("iac", "--profile", "local", "--hash", "abc"),
    ("iac", "--platform", "qemu", "--profile", "local", "--replay", "run", "--analysis", "prior"),
    ("iac", "--platform", "qemu", "--profile", "local", "--replay", "run", "--app"),
    ("qemu-iac", "--profile", "local", "--replay", "run", "--app"),
    ("qemu-iac", "--profile", "local", "--hash", "abc", "--platform", "other"),
    ("validate", "--hcl", "main.tf.json", "--provider", "qemu", "--platform", "other"),
])
def test_invalid_cli_arguments_are_json(monkeypatch, capsys, pipeline, args):
    assert run_json(monkeypatch, capsys, *args, code=2)["status"] == "failed"
    pipeline.assert_not_called()


def test_validation_requires_explicit_plugin_selection(monkeypatch, capsys, tmp_path):
    entry, = install(monkeypatch, Example.name)
    (tmp_path / "platform.json").write_text(json.dumps({"name": Example.name, "version": Example.version}))
    path = tmp_path / "main.tf.json"
    path.write_text("{}")

    def rejected(path, *flags):
        result = run_json(monkeypatch, capsys, "validate", "--hcl", str(path), *flags, code=1)
        assert not result["valid"]
        return result["tiers"][0]["issues"][0]["message"]

    assert "--platform" in rejected(path)
    assert "--platform" in rejected(path, "--provider", "tencentcloud")
    assert "--platform" in rejected(tmp_path / "main.tf", "--platform", Example.name)
    entry.load.assert_not_called()
    assert "inputs.json" in rejected(path, "--platform", Example.name)
    entry.load.assert_called_once_with()
