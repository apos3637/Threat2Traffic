"""Typed VT observations and accepted evidence paths for offline lab design."""

from collections import Counter
import re

from Task1.evidence_graph.models import ConstraintCategory
from Task1.vt_client.summary import PROTOCOL_FIELDS
from Task2.iac.artifacts import require


# Only names from Task1's three sanitized agent inputs may appear in a citation.
_FIELDS = {
    "agent_static": {"format", "architecture", "gnu_linux_header"},
    "agent_behavior": {
        "sandbox_reports", "event_counts", "transport_counts", *PROTOCOL_FIELDS.values(),
        "event_counts.files_written", "event_counts.files_deleted", "event_counts.ip_traffic",
        "event_counts.command_executions", "transport_counts.other",
    },
    "agent_threat": {
        "linux_sandbox", "mitre_ids", "engine_counts", "engine_counts.malicious",
        "engine_counts.suspicious", "engine_counts.undetected",
    },
}
_CATEGORIES = {category.value for category in ConstraintCategory}
_COUNTS = {**PROTOCOL_FIELDS, "files_written": "event_counts.files_written"}


def _count(value) -> int:
    require(type(value) is int and 0 <= value < 2**53, "Expected a nonnegative JSON-safe count")
    return value


def _reports(summary: dict) -> list[dict]:
    # Older analyses only have totals. They cannot establish co-occurrence.
    if "report_observations" not in summary:
        return []
    rows = summary["report_observations"]
    sandboxes = summary.get("sandboxes")
    require(type(rows) is list and type(sandboxes) is list and len(rows) == len(sandboxes),
            "Expected one observation record per sandbox report")
    reports, totals = [], Counter()
    for index, row in enumerate(rows):
        require(type(row) is dict and type(row.get("protocols")) is dict,
                "Malformed sandbox observations")
        protocols = {p: _count(row["protocols"].get(p)) for p in PROTOCOL_FIELDS}
        writes = _count(row.get("files_written"))
        reports.append({"index": index, "protocols": protocols, "files_written": writes})
        totals.update(protocols)
        totals["files_written"] += writes
    for key, field in _COUNTS.items():
        group, name = field.split(".")
        aggregate = summary.get(group)
        require(type(aggregate) is dict and _count(aggregate.get(name, 0)) == totals[key],
                "Per-report observations disagree with VT totals")
    return reports


def _node_id(value, prefix: str) -> bool:
    return type(value) is str and re.fullmatch(prefix + r"_[0-9a-f]{8}", value) is not None


def _score(value) -> float:
    require(type(value) in (int, float) and 0 <= value <= 1, "Invalid evidence score")
    return value


def planning_evidence(summary: dict, paths: dict) -> dict:
    """Project accepted_paths() without graph prose, sample or sandbox identifiers.

    Each observation and its field share an index. Their support edges point to
    the hypothesis, whose validation edge points to the conclusion key.
    """
    require(type(summary) is dict and type(paths) is dict, "Expected VT summary and accepted paths")
    if "backend" in summary:
        backend = summary["backend"]
        require(backend in (None, "report", "codex", "openai"), "Invalid analysis backend")
        require(not paths or backend in ("codex", "openai"), "Unexpected graph for a report or bare spec")
    conclusions, observation_fields = {}, {}
    hypotheses = set()
    for cid, path in paths.items():
        require(_node_id(cid, "con") and type(path) is dict, "Invalid conclusion reference")
        agent, category = path.get("agent"), path.get("category")
        require(type(agent) is str and (agent in _FIELDS or agent == "deliberation") and
                type(category) is str and category in _CATEGORIES, "Invalid evidence source or category")
        hid, decision = path.get("hypothesis"), path.get("decision")
        confidence = _score(path.get("confidence"))
        require(_node_id(hid, "hyp") and hid not in hypotheses and type(decision) is dict
                and decision.get("hypothesis") == hid and _score(decision.get("confidence")) == confidence,
                "Conclusion and accepted hypothesis disagree")
        hypotheses.add(hid)
        observations, fields = path.get("observations"), path.get("fields")
        require(type(observations) is list and type(fields) is list and 0 < len(fields) == len(observations),
                "Expected one field per supporting observation")
        owners = path.get("observation_agents", [agent] * len(fields))
        require(type(owners) is list and len(owners) == len(fields), "Invalid observation sources")
        for obs, field, owner in zip(observations, fields, owners, strict=True):
            require(_node_id(obs, "obs") and type(field) is str and type(owner) is str
                    and owner in _FIELDS and field in _FIELDS[owner],
                    "Invalid observation citation")
            require(observation_fields.setdefault(obs, (owner, field)) == (owner, field), "Conflicting observation fields")
        require(len(set(observations)) == len(observations), "Duplicate support edge")
        conclusions[cid] = {
            "category": category, "agent": agent, "hypothesis": hid, "confidence": confidence,
            "observations": observations.copy(), "fields": fields.copy(),
            "support": _score(decision.get("support")), "preference": _score(decision.get("preference")),
        }
        if "observation_agents" in path:
            conclusions[cid]["observation_agents"] = owners.copy()
    return {"conclusions": conclusions, "reports": _reports(summary)}
