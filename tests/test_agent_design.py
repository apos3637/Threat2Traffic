"""Two different, runnable designs can implement exactly the same accepted evidence."""

from copy import deepcopy

import pytest

from Task1.spec_extractor.models import (
    Architecture, EnvironmentSpecification, NetworkConstraint, NetworkProtocol, OSFamily, OSRequirement,
)
from Task2.iac.analysis import Analysis
from Task2.iac.artifacts import ROOT, write_json
from Task2.iac.terraform import Terraform
from Task2.platforms.qemu import Adapter
from Task2.validators.syntax_validator import TerraformValidator

CITATIONS = {"dns": "con_11111111", "tcp": "con_22222222"}


@pytest.fixture
def inputs():
    spec = EnvironmentSpecification(
        "b" * 64, OSRequirement(OSFamily.LINUX, architecture=Architecture.ARM64),
        network_constraints=NetworkConstraint(requires_internet=False,
                                              protocols=[NetworkProtocol.DNS, NetworkProtocol.TCP]))
    spec.hardware_profile.min_memory_mb = 1536
    spec.hardware_profile.min_disk_mb = 4097
    paths = {}
    for protocol, field in (("tcp", "transport_counts.tcp"), ("dns", "event_counts.dns_lookups")):
        cid = CITATIONS[protocol]
        hid = cid.replace("con_", "hyp_")
        paths[cid] = {"agent": "agent_behavior", "category": "network_protocol",
                      "hypothesis": hid, "observations": [cid.replace("con_", "obs_")],
                      "fields": [field], "confidence": 1.0,
                      "decision": {"hypothesis": hid, "support": 1.0, "confidence": 1.0, "preference": 1.0}}
    facts = Analysis(spec, {"backend": "codex", "transport_counts": {"tcp": 1},
                            "event_counts": {"dns_lookups": 1}}, paths)
    adapter = Adapter()
    profile = adapter.load_profile(ROOT / "Task2/profiles/qemu.yaml")
    return adapter.build_inputs(profile, facts)


def service(name, protocol, runtime, port):
    return {"id": name, "protocol": protocol, "port": port, "runtime": runtime, "requests": 2,
            "evidence": [CITATIONS[protocol]], "reason": "测试隔离服务的可达性和重复响应。"}


@pytest.fixture
def design():
    return {"software": ["iproute2", "python3"], "segments": [["resolver", "stream"]],
            "services": [service("resolver", "dns", "python3", 1053),
                         service("stream", "tcp", "python3", 12000)],
            "hardware": {"vcpus": 2, "memory_mb": 1800, "disk_gib": 10},
            "omitted": {}, "scratch_mib": 13, "rationale": "在同一个测试网段中独立核对两项服务。"}


def fixture_document(design):
    """Terraform JSON fixture for exercising the contract, never used in production."""
    nodes = {"vm": {"input": {"kind": "machine", **{k: "${var.lab." + k + "}"
                       for k in ("vcpus", "memory_mb", "disk_gib", "scratch_mib")}}}}
    for pkg in design["software"]:
        nodes[pkg] = {"input": {"kind": "package", "name": pkg}}
    for slot, group in enumerate(design["segments"]):
        label = f"edge_{slot}"
        nodes[label] = {"input": {"kind": "link", "slot": slot}}
        for key in group:
            svc = next(s for s in design["services"] if s["id"] == key)
            service_ref = "${var.lab.services." + key
            nodes[key] = {"input": {"kind": "service", "protocol": svc["protocol"], "id": key,
                                    "runtime": "${terraform_data." + svc["runtime"] + ".input.name}",
                                    "port": service_ref + ".port}", "requests": service_ref + ".requests}",
                                    "link": "${terraform_data." + label + ".input.slot}"}}
    nodes["capture"] = {
        "triggers_replace": {k: "${terraform_data." + k + ".input}" for k in nodes},
        "provisioner": {"local-exec": {"command": "run_vm.py", "interpreter": ["/usr/bin/env", "python3", "-I"],
                                        "environment": {"LAB_CONFIG": "${jsonencode(self.triggers_replace)}"}}}}
    return {"terraform": {"required_version": ">= 1.4.0"}, "variable": {"lab": {"type": "any"}},
            "resource": {"terraform_data": nodes}}


@pytest.mark.skipif(not TerraformValidator.is_available(), reason="Terraform required")
def test_same_evidence_permits_distinct_real_plans(tmp_path, inputs, design):
    adapter = Adapter()
    other = deepcopy(design)
    other["software"].append("dnspython")
    other["services"].append(service("second", "dns", "dnspython", 2053))
    other.update(segments=[["resolver"], ["second", "stream"]], scratch_mib=0)
    other["hardware"].update(memory_mb=2048, disk_gib=8)
    for n, candidate in enumerate((design, other)):
        root = tmp_path / str(n)
        root.mkdir()
        adapter.check_design(candidate, inputs)
        doc = fixture_document(candidate)
        resolved = adapter.validate_iac(doc, candidate, inputs)
        assert resolved["stream"]["link"] == n
        assert resolved["vm"]["memory_mb"] == candidate["hardware"]["memory_mb"]
        if n:
            assert resolved["second"]["runtime"] == "dnspython"
        write_json(root / "main.tf.json", doc)
        write_json(root / "terraform.tfvars.json", adapter.parameters(candidate, inputs))
        plan = Terraform(ROOT, root, adapter).plan()
        adapter.check_plan(plan, resolved)
        assert not (root / "terraform.tfstate").exists()


@pytest.mark.parametrize("path,bad", [
    ("hardware.vcpus", 7), ("hardware.disk_gib", 4), ("hardware.memory_mb", 1535),
    ("hardware.disk_gib", 129), ("hardware.vcpus", True),
    ("software", ["iproute2", "python3", "h11"]), ("scratch_mib", 65),
    ("segments", [["resolver", "resolver"]]), ("services.0.id", "bad/path"),
    ("services.0.evidence", []), ("services.1.evidence", ["con_deadbeef"]),
    ("services.0.evidence", [CITATIONS["tcp"]]), ("services.0.port", 22),
    ("services.0.port", 32768), ("services.0.runtime", "untrusted"),
    ("services.0.requests", True), ("services.0.requests", 5), ("services.0.reason", ""),
    ("services.0.protocol", "http"), ("omitted", {"tcp": "unused"}),
])
def test_invalid_design_fails_closed(path, bad, design, inputs):
    *parts, field = path.split(".")
    obj = design
    for part in parts:
        obj = obj[int(part) if part.isdigit() else part]
    obj[field] = bad
    with pytest.raises(ValueError):
        Adapter().check_design(design, inputs)


def test_grouping_cannot_drop_a_service_silently(inputs, design):
    design["segments"] = [["stream"]]
    design["services"].pop(0)
    with pytest.raises(ValueError, match="omitted"):
        Adapter().check_design(design, inputs)
    design["omitted"]["dns"] = "本次仅测独立的传输能力，解析在另一份报告中。"
    Adapter().check_design(design, inputs)


def test_separate_instances_share_budget(inputs, design):
    design["services"].append(service("clone", "dns", "python3", 53))
    design["segments"][0].append("clone")
    with pytest.raises(ValueError, match="different segments"):
        Adapter().check_design(design, inputs)
    design["segments"] = [["resolver", "stream"], ["clone"]]
    design["services"][0]["requests"] = 3
    with pytest.raises(ValueError, match="budget"):
        Adapter().check_design(design, inputs)


@pytest.mark.parametrize("key,value", [
    ("id", "stream"), ("protocol", "tcp"), ("runtime", "${terraform_data.iproute2.input.name}"),
    ("port", "${var.lab.services.stream.port}"), ("requests", 4), ("link", 0),
])
def test_wrong_service_reference_cannot_reach_plan(key, value, inputs, design):
    doc = fixture_document(design)
    doc["resource"]["terraform_data"]["resolver"]["input"][key] = value
    with pytest.raises(ValueError):
        Adapter().validate_iac(doc, design, inputs)
