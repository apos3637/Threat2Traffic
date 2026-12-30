"""Standalone validation uses only reviewed QEMU lab JSON and local Terraform."""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from Task2 import cli
from Task2.qemu_lab.contract import parameters
from Task2.validators.syntax_validator import TerraformValidator


@pytest.fixture
def lab(tmp_path):
    inputs = {
        "guest": "ubuntu-24.04-arm64", "vcpus": 2, "memory_mb": 2048, "disk_gib": 16,
        "write_evidence": False, "protocols": ["udp"], "observations": {"udp": 1},
        "required_software": [], "optional_software": [], "required_ports": [9001],
    }
    design = {
        "software": ["python3", "iproute2"], "segments": [["udp"]],
        "services": [{"protocol": "udp", "port": 9001, "requests": 1}],
        "scratch_mib": 0, "rationale": "One isolated service.",
    }
    nodes = {
        "guest": {"input": {"kind": "machine", "vcpus": "${var.lab.vcpus}",
                            "memory_mb": "${var.lab.memory_mb}", "disk_gib": "${var.lab.disk_gib}",
                            "scratch_mib": "${var.lab.scratch_mib}"}},
        "python": {"input": {"kind": "package", "name": "python3"}},
        "ip": {"input": {"kind": "package", "name": "iproute2"}},
        "wire": {"input": {"kind": "link", "slot": 0}},
        "listener": {"input": {"kind": "service", "protocol": "udp",
                               "port": "${var.lab.services.udp.port}",
                               "requests": "${var.lab.services.udp.requests}",
                               "link": "${terraform_data.wire.input.slot}",
                               "runtime": "${terraform_data.python.input.name}"}},
    }
    nodes["capture"] = {
        "triggers_replace": {k: "${terraform_data." + k + ".input}" for k in nodes},
        "provisioner": {"local-exec": {
            "interpreter": ["/usr/bin/env", "python3", "-I"], "command": "run_vm.py",
            "environment": {"LAB_CONFIG": "${jsonencode(self.triggers_replace)}"},
        }},
    }
    main = {"terraform": {"required_version": ">= 1.4.0"}, "variable": {"lab": {"type": "any"}},
            "resource": {"terraform_data": nodes}}
    for name, value in (("main.tf.json", main), ("inputs.json", inputs),
                        ("requirements.json", design), ("terraform.tfvars.json", parameters(design, inputs))):
        (tmp_path / name).write_text(json.dumps(value))
    return tmp_path / "main.tf.json"


def run_cli(path, *flags):
    local = Path(__file__).resolve().parents[1] / ".tools" / "terraform"
    if not TerraformValidator.is_available():
        pytest.skip("Requires Terraform on PATH or in .tools")
    # Empty PATH exercises the local binary fallback. No user config or API keys.
    env = {"HOME": str(path.parent), "CHECKPOINT_DISABLE": "1",
           "PATH": "" if local.is_file() else os.environ["PATH"]}
    if path.name.endswith(".tf.json"):
        env["TF_CLI_ARGS_plan"] = "-invalid-if-inherited"
    process = subprocess.run(
        [sys.executable, "-m", "Task2.cli", "validate", "--hcl", str(path), "--json", *flags],
        text=True, capture_output=True, timeout=30, env=env,
    )
    assert process.returncode == 0, process.stdout + process.stderr
    report = json.loads(process.stdout)
    assert report["valid"] and report["file"] == str(path)
    return [tier["tier"] for tier in report["tiers"]]


def test_validated_plan_is_offline_and_read_only(lab):
    before = {p.name: p.read_bytes() for p in lab.parent.iterdir()}
    assert run_cli(lab, "--provider", "qemu") == ["syntax", "semantic"]
    assert run_cli(lab, "--provider", "qemu", "--syntax-only") == ["syntax"]
    assert {p.name: p.read_bytes() for p in lab.parent.iterdir()} == before


def test_native_hcl_still_works(tmp_path):
    path = tmp_path / "main.tf"
    path.write_text('resource "terraform_data" "test" { input = 42 }\n')
    assert run_cli(path) == ["syntax", "semantic"]


def reject(lab, monkeypatch, capsys, *flags):
    monkeypatch.setattr(sys, "argv", ["cli", "validate", "--provider", "qemu", "--hcl", str(lab),
                                     "--json", *flags])
    with pytest.raises(SystemExit) as error:
        cli.cli_main()
    assert error.value.code == 1
    report = json.loads(capsys.readouterr().out)
    assert not report["valid"]
    return report["tiers"][-1]["issues"][0]["message"]


@pytest.mark.parametrize(("change", "expected"), [
    ("provider", "Terraform document"), ("command", "runner"), ("tfvars", "terraform.tfvars.json"),
    ("missing", "requirements.json"), ("design", "synthetic exchanges"), ("extra", "extra.tf"),
    ("duplicate", "Duplicate JSON key"),
])
def test_contract_rejected_before_terraform(lab, monkeypatch, capsys, change, expected):
    def unexpected(*args, **kwargs):
        pytest.fail("Unapproved JSON reached Terraform")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", unexpected)
    doc = json.loads(lab.read_text())
    if change == "provider":
        doc["provider"] = {"external": {}}
        lab.write_text(json.dumps(doc))
    elif change == "command":
        doc["resource"]["terraform_data"]["capture"]["provisioner"]["local-exec"]["command"] = "extra.py"
        lab.write_text(json.dumps(doc))
    elif change == "tfvars":
        variables = lab.parent / "terraform.tfvars.json"
        values = json.loads(variables.read_text())
        values["lab"]["services"]["udp"]["requests"] = True
        variables.write_text(json.dumps(values))
    elif change == "missing":
        (lab.parent / "requirements.json").unlink()
    elif change == "design":
        design = lab.parent / "requirements.json"
        value = json.loads(design.read_text())
        value["services"][0]["requests"] = 2
        design.write_text(json.dumps(value))
    elif change == "extra":
        (lab.parent / "extra.tf").write_text('provider "external" {}')
    elif change == "duplicate":
        lab.write_text('{"terraform": {},' + lab.read_text()[1:])
    assert expected in reject(lab, monkeypatch, capsys, "--syntax-only")


def test_semantic_validation_checks_resolved_plan(lab, monkeypatch, capsys):
    commands = []

    async def run(self, cmd, cwd, timeout, *, isolated):
        assert isolated and Path(cwd) != lab.parent
        commands.append(cmd[1])
        if cmd[1] == "plan":
            assert json.loads((Path(cwd) / "terraform.tfvars.json").read_text()) == json.loads(
                (lab.parent / "terraform.tfvars.json").read_text())
        data = {"valid": True} if cmd[1] == "validate" else {}
        if cmd[1] == "show":
            data = {"planned_values": {"root_module": {"resources": []}}}
        return {"returncode": 0, "stdout": json.dumps(data), "stderr": ""}

    monkeypatch.setattr(TerraformValidator, "is_available", staticmethod(lambda: True))
    monkeypatch.setattr(TerraformValidator, "_run_command", run)
    assert "resource count" in reject(lab, monkeypatch, capsys)
    assert commands == ["init", "validate", "init", "plan", "show"]
