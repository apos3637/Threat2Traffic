"""The same core must work for a separately installed, non-VM Terraform adapter."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from Task1.spec_extractor.models import EnvironmentSpecification, OSFamily, OSRequirement
from Task2.iac.artifacts import ROOT, read, write_json
from Task2.iac.pipeline import Pipeline
from Task2.iac.registry import load_adapter
from Task2.iac.terraform import Terraform
from Task2.validators.syntax_validator import TerraformValidator
from test_qemu_contract import FakeCodexClient, adaptive_tcp_fixture

DESIGN = {"slots": 2}
DOCUMENT = {"variable": {"slots": {"type": "number"}},
            "output": {"selected": {"value": "${var.slots}"}}}
APPROVE = {"action": "approve", "reason": "已核对容量"}
SPEC = EnvironmentSpecification("b" * 64, OSRequirement(OSFamily.LINUX))


@pytest.fixture
def plugin(tmp_path, monkeypatch):
    """Install distribution metadata only in the test's temporary import path."""
    dist = tmp_path / "size_fixture-1.0.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Metadata-Version: 2.1\nName: size-fixture\nVersion: 1.0\n")
    (dist / "entry_points.txt").write_text("[threat2traffic.platforms]\nsize-fixture = size_fixture:SizeAdapter\n")
    shutil.copyfile(Path(__file__).parent / "fixtures/size_fixture.py", tmp_path / "size_fixture.py")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("PATH", str(ROOT / ".tools") + os.pathsep + os.environ["PATH"])
    (tmp_path / "capacity").write_text("3")
    return load_adapter("size-fixture")


@pytest.fixture
def stub_terraform_binary(tmp_path):
    """Satisfy the runner's local lookup only for tests that mock execution."""
    binary = tmp_path / ".tools" / "terraform"
    binary.parent.mkdir()
    binary.touch()


def test_external_plugin_discovered_without_loading_qemu(plugin, tmp_path):
    process = subprocess.run(
        [sys.executable, "-c", """
import sys
from Task2.iac.pipeline import Pipeline
from Task2.iac.registry import load_adapter
from Task2.validators.semantic_validator import SemanticValidator
from Task2 import cli
assert Pipeline(load_adapter('size-fixture')).adapter.name == 'size-fixture'
assert not [name for name in sys.modules if 'qemu' in name.lower()]
"""], cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(ROOT)},
        capture_output=True, text=True, timeout=20)
    assert process.returncode == 0, process.stderr


def create_source(tmp_path):
    report = {"file_report": {"data": {"id": SPEC.sample_hash, "attributes": {
        "type_description": "ELF", "magic": "ELF aarch64 GNU/Linux"}}},
        "behaviors": {"data": [{"attributes": {"sandbox_name": "Lab Linux",
                       "ip_traffic": [{"transport_layer_protocol": "tcp"}]}}]}}
    write_json(tmp_path / "report.json", report)
    fixture = adaptive_tcp_fixture({"protocols": ["tcp"], "required_ports": [], "required_software": [],
                                  "write_evidence": False})
    pipeline = Pipeline(load_adapter("qemu"), root=tmp_path, client_factory=lambda: FakeCodexClient(*fixture))
    return pipeline.generate(ROOT / "Task2/profiles/qemu.yaml",
                             report_path=tmp_path / "report.json", backend="report")


@pytest.mark.skipif(not TerraformValidator.is_available(), reason="Real Terraform required")
def test_port_analysis_to_another_adapter_and_make_real_plan(plugin, tmp_path):
    source = create_source(tmp_path)
    profile = tmp_path / "capacity"
    client = FakeCodexClient(DESIGN, DOCUMENT, APPROVE)
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: client)
    with pytest.raises(ValueError, match="Platform or adapter version"):
        pipeline.generate(profile, replay=source)
    folder = pipeline.generate(profile, analysis_dir=source)
    result = pipeline.terraform(folder)
    assert result["status"] == "planned" and result["platform"] == plugin.name
    assert (folder / "task1-spec.json").read_bytes() == (source / "task1-spec.json").read_bytes()
    assert read(folder, "inputs.json") == {"limit": 3, "observed_protocols": 1}
    assert read(folder, "spec.json") == {**read(folder, "task1-spec.json"), plugin.name: DESIGN}
    assert "hardware_profile" not in read(folder, "sources.json")
    assert read(folder, "plan.json")["outputs"]["selected"]["value"] == 2
    assert not {"probe.py", "run_vm.py", "traffic.pcap", "terraform.tfstate"} & result["files"].keys()
    assert len(client.prompts) == 3
    for forbidden in ("qemu", "capture", "terraform_data", "arm64", SPEC.sample_hash):
        assert forbidden not in " ".join(client.prompts).lower()

    # A replay uses the selected adapter and the same Terraform bytes, without a model.
    offline = Pipeline(load_adapter(plugin.name), root=tmp_path, client_factory=lambda: pytest.fail("model"))
    replay = offline.generate(profile, replay=folder)
    assert offline.terraform(replay)["iac_backend"] == "replay"
    assert (replay / "plan.json").read_bytes() == (folder / "plan.json").read_bytes()
    with pytest.raises(ValueError, match="planning only"):
        pipeline.terraform(folder, apply=True)


def test_reuse_rejects_changed_analysis_before_generation(plugin, tmp_path):
    source = create_source(tmp_path)
    (source / "task1-spec.json").write_text("{}")
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: pytest.fail("model"))
    with pytest.raises(ValueError, match="Changed analysis artifact"):
        pipeline.generate(tmp_path / "capacity", analysis_dir=source)


@pytest.fixture
def approved_plan(plugin, tmp_path, monkeypatch, stub_terraform_binary):
    def plan(runner):
        (runner.folder / "lab.plan").write_bytes(b"mock")
        return {"planned_values": {"outputs": {"selected": {"value": 2}}}}
    monkeypatch.setattr(Terraform, "plan", plan)
    client = FakeCodexClient(DESIGN, DOCUMENT, APPROVE)
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: client)
    folder = pipeline.generate(tmp_path / "capacity", spec=SPEC)
    pipeline.terraform(folder)
    return pipeline, folder


def test_replay_rejects_stopped_plan(plugin, tmp_path, approved_plan):
    client = FakeCodexClient(DESIGN, DOCUMENT, {"action": "stop", "reason": "停止审核"})
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: client)
    profile = tmp_path / "capacity"
    folder = pipeline.generate(profile, spec=SPEC)
    with pytest.raises(ValueError, match="stopped"):
        pipeline.terraform(folder)
    with pytest.raises(ValueError, match="successful reviewed run"):
        pipeline.generate(profile, replay=folder)
    assert len(client.prompts) == 3


@pytest.mark.parametrize("file", ["operations.json", "plan.json"])
def test_replay_rejects_altered_review_or_plan(tmp_path, approved_plan, file):
    pipeline, folder = approved_plan
    with (folder / file).open("a") as f:
        f.write(" ")
    with pytest.raises(ValueError, match="review artifacts"):
        pipeline.generate(tmp_path / "capacity", replay=folder)


def test_chain_replay_preserves_approval(tmp_path, approved_plan):
    pipeline, folder = approved_plan
    profile = tmp_path / "capacity"
    for _ in range(2):
        folder = pipeline.generate(profile, replay=folder)
        assert pipeline.terraform(folder)["iac_backend"] == "replay"


def test_replay_rejects_changed_inputs_and_contract_version(plugin, tmp_path, approved_plan):
    profile = tmp_path / "capacity"
    pipeline, folder = approved_plan
    profile.write_text("4")
    with pytest.raises(ValueError, match="constraints changed"):
        pipeline.generate(profile, replay=folder)
    plugin.version += 1
    with pytest.raises(ValueError, match="version mismatch"):
        pipeline.generate(profile, replay=folder)


@pytest.mark.usefixtures("stub_terraform_binary")
def test_generic_apply_requires_checked_plan_and_review(plugin, tmp_path, monkeypatch):
    calls = []
    plugin.apply_stage = "inventory"

    def plan(self):
        calls.append("plan")
        (self.folder / "lab.plan").write_bytes(b"plan")
        return {"planned_values": {"outputs": {"selected": {"value": 2}}}}

    def verify(folder, design):
        calls.append("inventory")
        return {"inventory": design["slots"]}

    monkeypatch.setattr(Terraform, "plan", plan)
    monkeypatch.setattr(Terraform, "apply", lambda self: calls.append("apply"))
    monkeypatch.setattr(plugin, "verify_apply", verify)
    client = FakeCodexClient(DESIGN, DOCUMENT, APPROVE, {"action": "accept", "reason": "容量一致"})
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: client)
    folder = pipeline.generate(tmp_path / "capacity", spec=SPEC)
    result = pipeline.terraform(folder, apply=True)
    assert calls == ["plan", "apply", "inventory"]
    assert result["status"] == "completed" and result["measurements"] == {"inventory": 2}
    assert [row["stage"] for row in read(folder, "operations.json")["decisions"]] == ["plan", "inventory"]


@pytest.mark.usefixtures("stub_terraform_binary")
def test_plan_mismatch_stops_before_review_or_apply(plugin, tmp_path, monkeypatch):
    plugin.apply_stage = "inventory"
    monkeypatch.setattr(plugin, "verify_apply", lambda *_: pytest.fail("unexpected verification"))
    client = FakeCodexClient(DESIGN, DOCUMENT)
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: client)
    folder = pipeline.generate(tmp_path / "capacity", spec=SPEC)
    monkeypatch.setattr(Terraform, "plan", lambda self: {"planned_values": {"outputs": {"selected": {"value": 3}}}})
    monkeypatch.setattr(Terraform, "apply", lambda self: pytest.fail("unexpected apply"))
    with pytest.raises(ValueError, match="Unexpected selection"):
        pipeline.terraform(folder, apply=True)
    assert len(client.prompts) == 2


def test_analysis_only_cli_then_offline_import_without_vm_or_terraform(tmp_path, monkeypatch, capsys, plugin):
    from Task2 import cli
    from Task2.iac import analysis

    report = {"file_report": {"data": {"id": SPEC.sample_hash, "attributes": {
        "type_description": "ELF", "magic": "ELF x86-64 GNU/Linux"}}}, "behaviors": None}
    write_json(tmp_path / "report.json", report)
    export = analysis.export
    monkeypatch.setattr(analysis, "export", lambda **kw: export(**kw, root=tmp_path))
    monkeypatch.setattr(analysis, "fetch_report", lambda *_: pytest.fail("unexpected VT request"))
    monkeypatch.setattr(analysis, "analyze", lambda *_: pytest.fail("unexpected analysis"))
    monkeypatch.setattr(sys, "argv", ["cli", "analyze", "--backend", "report", "--json",
                                     "--report", str(tmp_path / "report.json")])
    cli.cli_main()
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "analyzed" and result["conclusions"] == 0
    source = Path(result["directory"])
    assert set(result["files"]) == {"analysis-manifest.json", "analysis.json", "sources.json", "task1-spec.json"}
    assert read(source, "task1-spec.json")["os_requirements"]["architecture"] == "x64"
    assert not (source / "platform.json").exists()
    client = FakeCodexClient(DESIGN, DOCUMENT)
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: client)
    folder = pipeline.generate(tmp_path / "capacity", analysis_dir=source)
    assert len(client.prompts) == 2 and read(folder, "inputs.json")["observed_protocols"] == 0
    assert (folder / "task1-spec.json").read_bytes() == (source / "task1-spec.json").read_bytes()


@pytest.mark.parametrize("extra", [".terraformrc", "replay.json", "revision.json"])
def test_unapproved_runtime_inputs_are_rejected_before_init(plugin, tmp_path, monkeypatch, extra):
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: FakeCodexClient(DESIGN, DOCUMENT))
    folder = pipeline.generate(tmp_path / "capacity", spec=SPEC)
    write_json(folder / extra, {})
    monkeypatch.setattr(Terraform, "plan", lambda *_: pytest.fail("unexpected init"))
    with pytest.raises(ValueError, match="Unexpected Terraform CLI|missing required artifacts"):
        pipeline.terraform(folder)


def test_apply_without_postcheck_is_rejected_before_terraform(plugin, tmp_path, monkeypatch):
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: FakeCodexClient(DESIGN, DOCUMENT))
    folder = pipeline.generate(tmp_path / "capacity", spec=SPEC)
    plugin.apply_stage = "inventory"
    monkeypatch.setattr(Terraform, "plan", lambda *_: pytest.fail("unexpected init"))
    with pytest.raises(ValueError, match="deployment verification"):
        pipeline.terraform(folder, apply=True)


@pytest.mark.usefixtures("stub_terraform_binary")
def test_terraform_suppresses_platform_credentials_in_diagnostics(plugin, tmp_path, monkeypatch, capsys):
    token = 'private-"test"-value'
    monkeypatch.setattr(plugin, "terraform_env", lambda: {"EXAMPLE_TOKEN": token})

    def launch(args, **kwargs):
        assert kwargs["env"]["EXAMPLE_TOKEN"] == token
        return subprocess.CompletedProcess(args, 1, stdout="stdout " + token, stderr=json.dumps(token))
    monkeypatch.setattr(subprocess, "run", launch)
    with pytest.raises(subprocess.CalledProcessError):
        Terraform(tmp_path, tmp_path, plugin).plan()
    output = (tmp_path / "terraform.log").read_text() + capsys.readouterr().out
    assert "[redacted]" in output and "private-" not in output
