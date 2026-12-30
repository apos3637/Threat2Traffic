"""Coverage of accepted constraints through the portable spec and offline QEMU checks."""

import asyncio
import json
from unittest.mock import AsyncMock, Mock

import pytest

from Task1.evidence_graph.graph import EvidenceGraph
from Task1.evidence_graph.models import ConstraintCategory as C, EvidenceNode
from Task1.spec_extractor.extractor import SpecificationExtractor
from Task1.spec_extractor.models import NetworkProtocol as Protocol
from Task2.iac import analysis
from Task2.iac.spec import load_spec_from_file
from Task2.platforms.qemu import Adapter
from Task2.validators.qemu_hvf import Network, QemuProfile, check_requirements


PROFILE = QemuProfile("unused.img", "qcow2", "linux", "arm64", 2, 2048, Network("none"), disk_gib=8)
REPORT = {"backend": "report", "transport_counts": {"tcp": 1}, "event_counts": {"dns_lookups": 1}}


def extract(*facts):
    graph = EvidenceGraph()
    for category, content, *metadata in facts:
        graph.add_node(EvidenceNode.create_conclusion(content, category, 0.9, *metadata))
    spec = SpecificationExtractor().extract(graph, "a" * 64)
    assert {c.conclusion_id for c in spec.constraint_coverage} == {n.id for n in graph.get_conclusions()}
    return spec


def linux(*facts):
    return extract((C.OS_VERSION, "Linux"), (C.OS_ARCHITECTURE, "64-bit ARM64"),
                   (C.NETWORK_PROTOCOL, "Observed TCP"), *facts)


def inputs(spec, summary=None):
    return Adapter().build_inputs(PROFILE, analysis.Analysis(spec, summary or {}, {}))


def tcp_design():
    return {
        "hardware": {"vcpus": 1, "memory_mb": 1024, "disk_gib": 4},
        "software": ["iproute2", "python3"], "segments": [["stream"]], "scratch_mib": 0,
        "services": [{"id": "stream", "protocol": "tcp", "port": 9100, "runtime": "python3",
                      "requests": 1, "evidence": [], "reason": "传输层测试"}],
        "omitted": {"dns": "本次仅测试独立的传输能力。"}, "rationale": "验证单一传输层服务。",
    }


def test_appendix_b1_constraints_survive_export_and_import(tmp_path):
    spec = extract((C.RUNTIME_DEPENDENCY, ".NET Framework 4.5"), (C.OS_VERSION, "Target: Windows 10"),
                   (C.PERMISSION, "Admin privileges"))
    path = tmp_path / "task1-spec.json"
    spec.save(path)
    reloaded = load_spec_from_file(path)
    assert reloaded.to_dict() == spec.to_dict()
    dep, = reloaded.software_dependencies
    assert (dep.name, dep.version_constraint) == (".NET Framework", "4.5")
    assert reloaded.os_requirements.specific_versions == ["Windows 10"]
    assert reloaded.required_permissions == ["administrator"]
    assert {row.field for row in reloaded.constraint_coverage if row.status == "mapped"} == {
        "software_dependencies", "os_requirements.specific_versions", "required_permissions",
    }


def test_distinct_versions_and_stricter_minimum_are_not_overwritten():
    spec = linux((C.RUNTIME_DEPENDENCY, "Python >= 3.11"), (C.SOFTWARE_DEPENDENCY, "Python 3.12."),
                 (C.SOFTWARE_DEPENDENCY, "Python at least 3.10"),
                 (C.HARDWARE_MEMORY, "at least 2 GiB"), (C.HARDWARE_MEMORY, "1024 MB"))
    assert {d.version_constraint for d in spec.software_dependencies} == {">=3.11", "3.12", ">=3.10"}
    assert spec.hardware_profile.min_memory_mb == 2048
    with pytest.raises(ValueError, match="version constraint"):
        inputs(spec)


def test_explicit_flags_take_precedence_over_prose():
    spec = linux((C.NETWORK_PROTOCOL, "DNS observed", {"required": True}),
                 (C.NETWORK_PROTOCOL, "TCP required", {"required": False}),
                 (C.SOFTWARE_DEPENDENCY, 'Requires "dnslib"', {"required": False}))
    result = inputs(spec)
    assert result["required_protocols"] == ["dns"]
    assert result["optional_software"] == ["dnslib"]
    with pytest.raises(ValueError, match="boolean"):
        linux((C.NETWORK_PROTOCOL, "DNS", {"required": "false"}))


@pytest.mark.parametrize("fact", ["DNS is not required", "Does not require DNS", "不需要 DNS"])
def test_negated_requirements_are_not_mandatory(fact):
    spec = linux((C.NETWORK_PROTOCOL, fact))
    assert inputs(spec)["required_protocols"] == []
    explicit = linux((C.NETWORK_PROTOCOL, fact, {"required": True}))
    assert inputs(explicit)["required_protocols"] == ["dns"]


@pytest.mark.parametrize("text,flag", [
    ("Requires direct Internet access via HTTP", "requires_internet"),
    ("Requires an HTTP proxy", "uses_proxy"),
    ("Requires a proxy", "uses_proxy"),
])
def test_connectivity_is_not_reduced_to_a_local_protocol(text, flag):
    spec = linux((C.NETWORK_PROTOCOL, text))
    assert getattr(spec.network_constraints, flag)
    with pytest.raises(ValueError, match="internet|proxy"):
        inputs(spec)


@pytest.mark.parametrize("text", ["Requires DNS and MQTT", "Requires MQTT, DNS", "Requires DNS or HTTP"])
def test_partial_protocol_match_keeps_unmapped_requirement(text):
    spec = linux((C.NETWORK_PROTOCOL, text))
    missing, = [c for c in spec.constraint_coverage if c.status == "unsupported"]
    assert missing.detail == text
    with pytest.raises(ValueError, match="constraint_coverage"):
        inputs(spec)


def test_multiple_known_protocols_remain_supported():
    fact = (C.NETWORK_PROTOCOL, "Requires DNS and HTTP/1.1")
    assert inputs(linux(fact))["required_protocols"] == ["dns", "http"]


def test_multiple_packages_and_parenthesized_versions_survive_export(tmp_path):
    spec = linux((C.SOFTWARE_DEPENDENCY, 'Requires "python3" and "dnslib"'))
    assert inputs(spec)["required_software"] == ["dnslib", "python3"]
    versioned = linux((C.RUNTIME_DEPENDENCY, 'Requires "python3.11"'))
    assert versioned.software_dependencies[0].version_constraint == "3.11"
    spec = linux((C.RUNTIME_DEPENDENCY, 'Requires Python (>=3.15) and "dnslib"'))
    path = tmp_path / "spec.json"
    spec.save(path)
    imported = load_spec_from_file(path)
    assert {d.name: d.version_constraint for d in imported.software_dependencies} == {
        "Python": ">=3.15", "dnslib": None,
    }
    with pytest.raises(ValueError, match="version constraint"):
        inputs(imported)


def test_local_endpoint_facts_remain_local_and_incompatible_with_the_lab():
    spec = linux((C.NETWORK_DOMAIN, "test.example.invalid"), (C.NETWORK_IP, "192.0.2.1"))
    net = spec.network_constraints
    assert net.requires_internet
    assert net.domains == ["test.example.invalid"] and net.ip_addresses == ["192.0.2.1"]
    assert {e.value for e in net.endpoints} == {*net.domains, *net.ip_addresses}
    with pytest.raises(ValueError, match="internet") as error:
        inputs(spec)
    assert "test.example.invalid" not in str(error.value)


@pytest.mark.parametrize("category,content", [
    (C.RUNTIME_DEPENDENCY, "Unrecognized runtime"),
    (C.FILE_SYSTEM, "Must provide a specific persistent directory"),
    (C.REGISTRY, "A required registry setting"),
    (C.NETWORK_PROTOCOL, "Requires an unknown protocol"),
    (C.HARDWARE_MEMORY, "An unspecified memory requirement"),
])
def test_no_required_conclusion_disappears_when_unparsed(category, content, tmp_path):
    spec = linux((category, content))
    path = tmp_path / "spec.json"
    spec.save(path)
    spec = load_spec_from_file(path)
    missing, = [c for c in spec.constraint_coverage if c.status == "unsupported"]
    assert (missing.category, missing.detail) == (category.value, content)
    with pytest.raises(ValueError, match="constraint_coverage") as error:
        inputs(spec)
    assert content not in str(error.value)


@pytest.mark.parametrize("item,field,value", [
    ("os_requirements", "required_features", ["private-marker"]),
    ("os_requirements", "language", "en-US"),
    ("os_requirements", "specific_versions", ["Debian"]),
    ("os_requirements", "specific_versions", ["Ubuntu 22.04"]),
    ("os_requirements", "min_version", "Ubuntu 24.10"),
    ("os_requirements", "max_version", "22.04"),
    ("os_requirements", "min_version", "unversioned"),
    ("hardware_profile", "cpu_features", ["private-marker"]),
    ("network_constraints", "dns_servers", ["private-marker"]),
    ("network_constraints", "domains", ["private-marker"]),
])
def test_unsupported_requirements_stop_before_design(item, field, value):
    spec = linux()
    setattr(getattr(spec, item), field, value)
    with pytest.raises(ValueError) as error:
        inputs(spec)
    assert "private-marker" not in str(error.value)


@pytest.mark.parametrize("text", ["Ubuntu 22.04", "Linux Ubuntu 22.04"])
def test_linux_distribution_version_is_preserved(text):
    spec = linux((C.OS_VERSION, text))
    assert spec.os_requirements.specific_versions == ["Ubuntu 22.04"]
    with pytest.raises(ValueError, match="specific_versions"):
        inputs(spec)


def test_only_the_pinned_lab_can_assert_an_ubuntu_release():
    spec = linux((C.OS_VERSION, "Ubuntu 24.04 LTS"))
    spec.os_requirements.min_version = "Ubuntu 22.04"
    spec.os_requirements.max_version = "24.04"
    assert inputs(spec)["guest"] == "ubuntu-24.04-arm64"
    assert check_requirements(PROFILE, 8 * 2**30, spec)


def test_permission_and_cpu_constraints_are_never_provisioned():
    spec = linux((C.PERMISSION, "Admin privileges"), (C.HARDWARE_CPU, "feature-marker"))
    with pytest.raises(ValueError) as error:
        inputs(spec)
    assert "required_permissions" in str(error.value) and "cpu_features" in str(error.value)
    assert "feature-marker" not in str(error.value)


def test_observations_can_be_omitted_with_explanation_but_not_mandatory_protocols(tmp_path):
    spec = linux((C.NETWORK_PROTOCOL, "DNS was observed"))
    path = tmp_path / "spec.json"
    spec.save(path)
    optional = inputs(load_spec_from_file(path), REPORT)
    assert optional["required_protocols"] == []
    Adapter().check_design(tcp_design(), optional)
    with pytest.raises(ValueError, match="omitted"):
        Adapter().check_design({**tcp_design(), "omitted": {"dns": "x"}}, optional)

    spec = linux((C.NETWORK_PROTOCOL, "DNS is mandatory"))
    spec.save(path)
    mandatory = inputs(load_spec_from_file(path), REPORT)
    assert mandatory["required_protocols"] == ["dns"]
    with pytest.raises(ValueError, match="Required protocols"):
        Adapter().check_design(tcp_design(), mandatory)


def test_legacy_report_and_bare_spec_keep_distinct_semantics(tmp_path):
    old = linux((C.NETWORK_PROTOCOL, "Observed DNS")).to_dict()
    old.pop("constraint_coverage")
    old["network_constraints"].pop("required_protocols")
    path = tmp_path / "old.json"
    path.write_text(json.dumps(old))
    spec = load_spec_from_file(path)
    assert spec.to_dict() == old
    report_inputs = inputs(spec, REPORT)
    assert "required_protocols" not in report_inputs
    Adapter().check_design(tcp_design(), report_inputs)
    with pytest.raises(ValueError, match="Required protocols"):
        Adapter().check_design(tcp_design(), inputs(spec))


def test_report_intersection_cannot_erase_a_required_protocol(tmp_path, monkeypatch):
    observed, accepted = linux(), linux((C.NETWORK_PROTOCOL, "Require DNS"))
    assert accepted.network_constraints.required_protocols == [Protocol.DNS]
    client = Mock(close=AsyncMock(), receipts=[])
    pipeline = Mock(analyze=AsyncMock(return_value=accepted))
    monkeypatch.setattr(analysis, "CodexClient", lambda: client)
    monkeypatch.setattr(analysis, "Stage1Orchestrator", lambda *a, **kw: pipeline)
    with pytest.raises(ValueError, match="positive report evidence"):
        asyncio.run(analysis.analyze({}, observed, tmp_path, "codex"))
    accepted.network_constraints.protocols = [Protocol.TCP]
    with pytest.raises(ValueError, match="absent"):
        inputs(accepted)


def test_only_explicit_temporary_storage_requires_nonzero_scratch(tmp_path):
    spec = linux((C.NETWORK_PROTOCOL, "Observed DNS"), (C.FILE_SYSTEM, "Observed file writes"))
    Adapter().check_design(tcp_design(), inputs(spec))
    spec = linux((C.NETWORK_PROTOCOL, "Observed DNS"), (C.FILE_SYSTEM, "Requires temporary writable space"))
    path = tmp_path / "spec.json"
    spec.save(path)
    mandatory = inputs(load_spec_from_file(path))
    with pytest.raises(ValueError, match="scratch"):
        Adapter().check_design(tcp_design(), mandatory)
    Adapter().check_design({**tcp_design(), "scratch_mib": 8}, mandatory)
