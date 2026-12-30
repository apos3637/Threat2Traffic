"""Validate Task1 provenance independently of platform resource semantics."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from Task1.deliberation.coordinator import DeliberationCoordinator
from Task1.evidence_graph.graph import EvidenceGraph
from Task1.evidence_graph.models import EdgeType
from Task1.evidence_graph.invariants import GraphInvariantChecker
from Task1.vt_client.summary import agent_inputs

from .adapter import PlatformAdapter
from .artifacts import read, require, same_json, write_json

ROLES = ("agent_static", "agent_behavior", "agent_threat")


def snapshot(raw, summary, observed):
    result = {
        "source": summary["source"], "sha256": summary["sha256"],
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
    }
    if raw is not None:
        result["reports"] = {
            key: hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            for key, value in raw.items() if key in ("file_report", "behaviors") and value is not None
        }
        result["behavior_reports"] = [
            {"id": row.get("id"), "sandbox": row["attributes"].get("sandbox_name"),
             "analysis_date": row["attributes"].get("analysis_date")}
            for row in (raw.get("behaviors") or {}).get("data", [])
        ]
        result["field_sources"] = {
            "architecture": "file_report.data.attributes.magic",
            "gnu_linux_header": "file_report.data.attributes.magic",
            "format": "file_report.data.attributes.type_description + magic",
            "linux_sandbox": "behaviors.data[].attributes.sandbox_name",
            "event_counts": "lengths of behaviors.data[].attributes.<field>",
            "transport_counts": "counts of behaviors.data[].attributes.ip_traffic[].transport_layer_protocol",
            "engine_counts": "file_report.data.attributes.last_analysis_stats",
            "mitre_ids": "behaviors.data[].attributes.mitre_attack_techniques[].id",
            "sandbox_reports": "length of behaviors.data",
        }
        if summary["backend"] != "report":
            result["agent_inputs"] = dict(zip(ROLES, agent_inputs(summary, observed), strict=True))
    return result


def check_graph(graph, review, sources):
    """Recheck the evidence edges, origin of each observation and accepted argument IDs."""
    evidence = EvidenceGraph.from_dict(graph)
    extension = review["grounded_extension"]
    accepted = {key.removeprefix("arg_") for key in extension["accepted"]}
    legacy = "schema_version" not in graph and "effective_attacks" not in extension
    if legacy:
        # Pre-1.5.0 snapshots also recorded audit-only leaves as reasoning. Ignore
        # those leaves on this in-memory copy, preserving the original archived bytes.
        for node in evidence.get_reasoning_nodes():
            incoming = evidence.get_incoming_edges(node.id)
            if (node.metadata.get("link_type") in ("cross_validation", "acceptance", "debate_outcome")
                    and not evidence.get_outgoing_edges(node.id) and incoming
                    and all(e.edge_type == EdgeType.INPUT for e in incoming)):
                evidence.remove_node(node.id)
    else:
        require(graph.get("schema_version") == 2, "Unsupported evidence graph format")
    violations = GraphInvariantChecker(evidence).check_all(accepted=accepted)
    require(not violations, f"Invalid evidence graph: {violations[:3]}")
    if not legacy:
        expected = DeliberationCoordinator.recompute_decision(evidence, extension["preferences"])
        require(same_json(expected, extension), "Grounded extension differs from evidence graph")
    for obs in evidence.get_observations():
        actual = sources["agent_inputs"][obs.source.value]
        for key in obs.metadata["evidence_type"].split("."):
            actual = actual[key]
        require(same_json(actual, obs.metadata["raw_data"]), "Observation differs from cited source field")
    paths = {}
    for con in evidence.get_conclusions():
        hid = con.metadata["source_hypothesis"]
        hyp = evidence.get_node(hid)
        support = evidence.get_supporting_observations(hid)
        if legacy:
            order = {e["source"]: i for i, e in enumerate(graph["edges"])
                     if e["type"] == "supports" and e["target"] == hid}
            support.sort(key=lambda obs: order[obs.id])
        path = {
            "category": con.category.value if con.category else None, "hypothesis": hid,
            "agent": hyp.source.value, "confidence": con.confidence,
            "observations": [obs.id for obs in support],
            "fields": [obs.metadata["evidence_type"] for obs in support],
            "decision": extension["preferences"]["arguments"]["arg_" + hid],
        }
        if any(obs.source != hyp.source for obs in support):
            path["observation_agents"] = [obs.source.value for obs in support]
        paths[con.id] = path
    require({"arg_" + path["hypothesis"] for path in paths.values()} == set(extension["accepted"]),
            "Grounded extension and conclusion set disagree")
    return paths


def accepted_paths(folder: Path) -> dict:
    if read(folder, "analysis.json").get("backend") not in ("codex", "openai"):
        return {}
    return check_graph(read(folder, "graph.json"), read(folder, "deliberation.json"),
                       read(folder, "sources.json"))


def extend(original: dict, additions: dict) -> dict:
    require(not original.keys() & additions.keys(), "Platform would overwrite core fields")
    return {**original, **additions}


def trace(adapter: PlatformAdapter, folder: Path, resolved: dict, *, status="generated") -> dict:
    """Validate the immutable evidence and join it to the adapter's resource decisions."""
    sources, summary, spec = (read(folder, f"{name}.json") for name in ("sources", "analysis", "spec"))
    inputs, design = read(folder, "inputs.json"), read(folder, "requirements.json")
    require(sources["sha256"] == spec["sample_hash"] == summary["sha256"], "Source hash mismatch")
    expected = extend(read(folder, "task1-spec.json"), {adapter.name: adapter.spec_extension(design, inputs)})
    require(same_json(spec, expected), "Resolved spec does not match Task1 and approved design")
    paths = accepted_paths(folder)
    data = extend({"sha256": sources["sha256"], "status": status, "source": sources["source"],
                   "graph_checked": bool(paths), "conclusions": paths},
                  adapter.trace_details(folder, resolved, paths, status=status))
    write_json(folder / "trace.json", data)
    return data
