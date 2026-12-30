"""Offline tests for the model-authored QEMU lab. Never apply a Terraform plan."""

import asyncio
import hashlib
import json

import pytest

from Task1.spec_extractor.models import (
    Architecture, EnvironmentSpecification, NetworkConstraint, NetworkProtocol, OSFamily, OSRequirement,
)
from Task1.utils.codex_client import parse_object
from Task2.qemu_lab import contract, generate, provenance, synthesis
from Task2.validators.qemu_hvf import Network, QemuProfile
from Task2.validators.syntax_validator import TerraformValidator


def create_tcp_fixture(inputs) -> tuple[dict, dict]:
    """Two independent model responses for a single isolated TCP service."""
    assert inputs["protocols"] == ["tcp"]
    design = {
        "software": sorted({"python3", "iproute2", *inputs["required_software"]}),
        "segments": [["tcp"]],
        "services": [{"protocol": "tcp", "port": (inputs["required_ports"] or [9007])[0], "requests": 1}],
        "scratch_mib": 8 if inputs["write_evidence"] else 0,
        "rationale": "只在隔离网段验证一次 TCP 交换。",
    }
    nodes = {
        "guest": {"input": {
            "kind": "machine", "vcpus": "${var.lab.vcpus}", "memory_mb": "${var.lab.memory_mb}",
            "disk_gib": "${var.lab.disk_gib}", "scratch_mib": "${var.lab.scratch_mib}",
        }},
        "lan": {"input": {"kind": "link", "slot": 0}},
        "echo": {"input": {
            "kind": "service", "protocol": "tcp", "port": "${var.lab.services.tcp.port}",
            "requests": "${var.lab.services.tcp.requests}", "link": "${terraform_data.lan.input.slot}",
            "runtime": "${terraform_data.python3.input.name}",
        }},
    }
    for package in design["software"]:
        nodes[package] = {"input": {"kind": "package", "name": package}}
    nodes["capture"] = {
        "triggers_replace": {name: "${terraform_data." + name + ".input}" for name in nodes},
        "provisioner": {"local-exec": {
            "interpreter": ["/usr/bin/env", "python3", "-I"], "command": "run_vm.py",
            "environment": {"LAB_CONFIG": "${jsonencode(self.triggers_replace)}"},
        }},
    }
    return design, {
        "terraform": {"required_version": ">= 1.4.0"},
        "variable": {"lab": {"type": "any"}},
        "resource": {"terraform_data": nodes},
    }


def adaptive_tcp_fixture(inputs):
    """A v2 mock selects a smaller machine and cites the current (random) graph IDs."""
    design, doc = create_tcp_fixture(inputs)
    design.update(hardware={"vcpus": 1, "memory_mb": 1536, "disk_gib": 6}, omitted={})
    design["services"][0].update(id="tcp", runtime="python3", reason="验证传输层", evidence=[])
    doc["resource"]["terraform_data"]["echo"]["input"]["id"] = "tcp"

    def cite(prompt):
        data = json.loads(prompt.split("The design constraints follow.\n", 1)[1])
        conclusions = data["evidence"]["conclusions"]
        design["services"][0]["evidence"] = [cid for cid, path in conclusions.items()
                                              if "transport_counts.tcp" in path["fields"]]
        return design

    return cite, doc


class FakeCodexClient:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.receipts = []
        self.prompts = []
        self.closed = False

    async def chat_json(self, messages, *, infrastructure=False):
        assert infrastructure
        self.prompts.append(messages[0]["content"])
        response = next(self.responses)
        if callable(response):
            response = response(self.prompts[-1])
        if isinstance(response, Exception):
            raise response
        self.last_response = response if isinstance(response, str) else json.dumps(response, ensure_ascii=False)
        self.receipts.append({"response_sha256": hashlib.sha256(self.last_response.encode()).hexdigest()})
        return parse_object(self.last_response)

    async def close(self):
        self.closed = True


@pytest.fixture
def inputs(tmp_path):
    profile = QemuProfile("unused.img", "qcow2", "linux", "arm64", 2, 2048, Network("none"), disk_gib=8)
    spec = EnvironmentSpecification(
        "a" * 64, OSRequirement(OSFamily.LINUX, architecture=Architecture.ARM64),
        network_constraints=NetworkConstraint(requires_internet=False, protocols=[NetworkProtocol.TCP],
                                              ports=[9021]),
    )
    summary = {"transport_counts": {"tcp": 1}, "event_counts": {}, "backend": "report",
               "source": "synthetic test", "sha256": spec.sample_hash}
    spec.save(str(tmp_path / "task1-spec.json"))
    synthesis.write_json(tmp_path / "analysis.json", summary)
    synthesis.write_json(tmp_path / "sources.json", provenance.snapshot(None, summary, spec, profile))
    return contract.build_inputs(profile, spec, summary, writable=False)


@pytest.mark.parametrize("change", [
    {"segments": [["tcp", "udp"]]}, {"segments": [["tcp"], ["tcp"]]},
    {"software": ["python3", "iproute2", "h11"]}, {"scratch_mib": 8},
    {"script": "extra.py"},
])
def test_reject_unapproved_design(inputs, change):
    design, _ = create_tcp_fixture(inputs)
    with pytest.raises(ValueError):
        contract.check_design({**design, **change}, inputs)


@pytest.mark.parametrize("change", [
    {"protocol": "udp"}, {"requests": True}, {"requests": 2}, {"port": 9008}, {"port": 22},
])
def test_service_must_match_evidence_and_required_port(inputs, change):
    design, _ = create_tcp_fixture(inputs)
    design["services"][0].update(change)
    with pytest.raises(ValueError):
        contract.check_design(design, inputs)


@pytest.mark.parametrize("path,value", [
    ("provider", {"local": {}}),
    ("terraform.required_providers", {"local": {"source": "hashicorp/local"}}),
    ("resource.local_file", {"extra": {}}),
    ("resource.terraform_data.guest.provisioner", {"local-exec": {"command": "extra.py"}}),
    ("resource.terraform_data.capture.provisioner.local-exec.command", "extra.py"),
    ("resource.terraform_data.capture.provisioner.local-exec.interpreter", ["/bin/sh"]),
    ("resource.terraform_data.capture.provisioner.local-exec.environment.PYTHONPATH", "."),
    ("resource.terraform_data.capture.triggers_replace.echo", "${terraform_data.guest.input}"),
    ("resource.terraform_data.guest.input.memory_mb", "${var.lab.disk_gib}"),
    ("resource.terraform_data.echo.input.requests", "${var.lab.services.tcp.requests + 1}"),
    ("resource.terraform_data.echo.input.port", 9021),
    ("resource.terraform_data.echo.input.link", "${terraform_data.lan.output.slot}"),
    ("resource.terraform_data.echo.input.runtime", "${terraform_data.iproute2.input.name}"),
    ("resource.terraform_data.echo.input.protocol", "udp"),
    ("resource.terraform_data.lan.input.slot", False),
])
def test_reject_unsafe_or_miswired_terraform(inputs, path, value):
    design, doc = create_tcp_fixture(inputs)
    *parents, key = path.split(".")
    target = doc
    for name in parents:
        target = target[name]
    target[key] = value
    with pytest.raises(ValueError):
        contract.validate_iac(doc, design, inputs)


def test_repair_preserves_accepted_responses(tmp_path, inputs, monkeypatch):
    design, doc = create_tcp_fixture(inputs)
    raw_design = json.dumps(design, ensure_ascii=False) + "\n"
    raw_doc = json.dumps(doc, indent=4)
    client = FakeCodexClient('{"software":[],"software":[]}', raw_design, {**doc, "provider": {}}, raw_doc)
    monkeypatch.setattr(synthesis, "CodexClient", lambda: client)
    resolved = asyncio.run(synthesis.synthesize(tmp_path, inputs))
    assert client.closed
    assert (tmp_path / "requirements.json").read_bytes() == raw_design.encode()
    assert (tmp_path / "main.tf.json").read_bytes() == raw_doc.encode()
    attempts = generate.read(tmp_path, "generation.json")["attempts"]
    assert [a["accepted"] for a in attempts] == [False, True, False, True]
    for index in (0, 2):
        assert attempts[index]["error"] in client.prompts[index + 1]
    assert '"rationale"' not in client.prompts[-1]
    assert generate.read(tmp_path, "terraform.tfvars.json") == {"lab": {
        "vcpus": 2, "memory_mb": 2048, "disk_gib": 8, "scratch_mib": 0,
        "services": {"tcp": {"port": 9021, "requests": 1}},
    }}
    assert resolved["echo"] == {"kind": "service", "protocol": "tcp", "port": 9021, "requests": 1,
                                "link": 0, "runtime": "python3"}


@pytest.mark.parametrize("design_accepted,failures,error", [
    (False, [RuntimeError("Codex CLI failed: no response")], RuntimeError),
    (True, ["", "", ""], ValueError),
    (True, [RuntimeError("Codex CLI failed: no response")], RuntimeError),
])
def test_no_template_after_failed_generation(tmp_path, inputs, monkeypatch, design_accepted, failures, error):
    design, _ = create_tcp_fixture(inputs)
    replies = [design, *failures] if design_accepted else failures
    client = FakeCodexClient(*replies)
    monkeypatch.setattr(synthesis, "CodexClient", lambda: client)
    with pytest.raises(error):
        asyncio.run(synthesis.synthesize(tmp_path, inputs, max_repairs=2))
    assert client.closed and len(client.prompts) == len(replies)
    assert (tmp_path / "requirements.json").exists() == design_accepted
    assert not list(tmp_path.glob("*.tf*"))


@pytest.mark.skipif(not TerraformValidator.is_available(), reason="Requires Terraform on PATH or in .tools")
def test_real_terraform_plan_matches_approved_graph(tmp_path, inputs, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(generate, "review", lambda *_a, **_k: {"action": "approve"})
    monkeypatch.setattr(generate, "trace", lambda *_a, **_k: {})
    client = FakeCodexClient(*create_tcp_fixture(inputs))
    monkeypatch.setattr(synthesis, "CodexClient", lambda: client)
    resolved = asyncio.run(synthesis.synthesize(tmp_path, inputs))
    generate.stage_runtime(tmp_path, resolved, offline=True)
    result = generate.terraform(tmp_path, apply=False)
    assert result["status"] == "planned"
    plan = {"planned_values": generate.read(tmp_path, "plan.json")}
    contract.check_plan(plan, resolved)
    resources = plan["planned_values"]["root_module"]["resources"]
    capture = next(r for r in resources if r["name"] == "capture")
    capture["values"]["triggers_replace"]["echo"]["port"] += 1
    with pytest.raises(ValueError, match="differs"):
        contract.check_plan(plan, resolved)
