"""Local, synthetic data only. No VT, model or hypervisor calls."""

import json

import pytest

from Task1.vt_client.summary import agent_inputs, summarize
from Task2.qemu_lab.context import planning_evidence


@pytest.fixture
def analysis():
    raw = {
        "file_report": {"data": {"id": "b" * 64, "attributes": {
            "magic": "ELF ARM aarch64 GNU/Linux private-marker",
            "popular_threat_classification": {"suggested_threat_label": "private-marker"},
        }}},
        "behaviors": {"data": [
            {"id": "private-report", "attributes": {
                "sandbox_name": "Linux private-marker",
                "dns_lookups": [{"hostname": "private.invalid"}],
                "ip_traffic": [{"transport_layer_protocol": "UDP", "destination_ip": "192.0.2.7"},
                               {"transport_layer_protocol": "private-marker"}],
                "files_written": ["/private-marker", "/private-file"],
                "command_executions": ["private-command"],
            }},
            {"attributes": {
                "sandbox_name": "Linux private-marker",
                "http_conversations": [{"url": "https://private.invalid"}],
                "ip_traffic": [{"transport_layer_protocol": "tcp"}],
            }},
            {"attributes": {"ip_traffic": [{"transport_layer_protocol": "TCP"}]}},
        ]},
    }
    return summarize(raw)


def test_summary_preserves_independent_and_co_observed_protocols(analysis):
    summary, spec = analysis
    rows = [
        {"protocols": {"dns": 1, "http": 0, "tcp": 0, "udp": 1}, "files_written": 2},
        {"protocols": {"dns": 0, "http": 1, "tcp": 1, "udp": 0}, "files_written": 0},
        {"protocols": {"dns": 0, "http": 0, "tcp": 1, "udp": 0}, "files_written": 0},
    ]
    assert summary["report_observations"] == rows
    assert summary["transport_counts"] == {"udp": 1, "tcp": 2, "other": 1}
    assert summary["event_counts"]["command_executions"] == 1
    legacy = {k: v for k, v in summary.items() if k != "report_observations"}
    assert agent_inputs(summary, spec) == agent_inputs(legacy, spec)
    assert all("report_observations" not in data for data in agent_inputs(summary, spec))
    assert planning_evidence(legacy, {}) == {"reports": [], "conclusions": {}}

    # Even a reused analysis with extra metadata cannot supply a report ID or a protocol.
    summary["report_observations"][0].update(index="private-marker", command="private-command")
    summary["report_observations"][1]["protocols"]["private-marker"] = 42
    assert planning_evidence({**summary, "backend": "report"}, {}) == {
        "reports": [dict(row, index=i) for i, row in enumerate(rows)], "conclusions": {},
    }


def test_no_synthetic_reports_for_a_bare_spec():
    assert planning_evidence({"backend": None, "sha256": "a" * 64}, {}) == {
        "reports": [], "conclusions": {},
    }


@pytest.fixture
def paths():
    return {"con_11bf58de": {
        "category": "network_protocol", "agent": "agent_behavior",
        "fields": ["transport_counts.tcp", "event_counts.ip_traffic"],
        "observations": ["obs_27182818", "obs_31415926"],
        "hypothesis": "hyp_0123abcd", "confidence": 0.8,
        "content": "private-marker", "raw_data": "private-command",
        "decision": {"hypothesis": "hyp_0123abcd", "confidence": 0.8,
                     "support": 0.5, "preference": 0.71, "attackers": ["private-marker"]},
    }}


def test_only_graph_edges_and_scores_reach_the_designer(analysis, paths):
    summary, spec = analysis
    summary["backend"] = "codex"
    context = planning_evidence(summary, paths)
    assert context["conclusions"] == {"con_11bf58de": {
        "category": "network_protocol", "agent": "agent_behavior",
        "fields": ["transport_counts.tcp", "event_counts.ip_traffic"],
        "observations": ["obs_27182818", "obs_31415926"],
        "hypothesis": "hyp_0123abcd", "confidence": 0.8, "support": 0.5, "preference": 0.71,
    }}
    del summary["report_observations"]
    assert planning_evidence(summary, paths) == {"reports": [], "conclusions": context["conclusions"]}
    for private in (spec.sample_hash, "private", "192.0.2.7", "https://"):
        assert private not in json.dumps(context)


@pytest.mark.parametrize("key, value", [
    ("agent", "agent_static"), ("agent", "arbitrary-identity"),
    ("category", "arbitrary-category"), ("fields", ["transport_counts.tcp"]),
    ("fields", ["transport_counts.tcp", "event_counts.secret"]),
    ("observations", ["obs_27182818", "obs_27182818"]),
    ("observations", ["obs_27182818", "obs_31415926\nprivate-command"]),
    ("hypothesis", "hyp_12121212"), ("confidence", True), ("confidence", float("nan")),
    ("decision.support", "0.5"), ("decision.preference", 2), ("decision.hypothesis", "hyp_deadbeef"),
])
def test_reject_invalid_graph_references_and_scores(analysis, paths, key, value):
    path = paths["con_11bf58de"]
    if key.startswith("decision."):
        path = path["decision"]
        key = key.split(".")[1]
    path[key] = value
    with pytest.raises(ValueError):
        planning_evidence(analysis[0], paths)


def test_reject_unsafe_conclusion_identifier(analysis, paths):
    with pytest.raises(ValueError, match="conclusion"):
        planning_evidence(analysis[0], {"con_12345678\nprivate-command": paths["con_11bf58de"]})


@pytest.mark.parametrize("backend", [None, "report", "private-command"])
def test_reject_unknown_backend_or_fabricated_graph(analysis, paths, backend):
    with pytest.raises(ValueError):
        planning_evidence({**analysis[0], "backend": backend}, paths)


@pytest.mark.parametrize("count", [-1, True, 1.0, "private-command", 2**64, 7])
def test_reject_untyped_or_inconsistent_report_counts(analysis, count):
    summary, _ = analysis
    summary["report_observations"][0]["protocols"]["dns"] = count
    with pytest.raises(ValueError):
        planning_evidence(summary, {})
