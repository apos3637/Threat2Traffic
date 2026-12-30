"""Report-only observations and platform-independent training requirements."""

import os
import re
from collections import Counter
from pathlib import Path

from dotenv import dotenv_values

from Task1.config import VTConfig
from Task1.spec_extractor.models import (
    Architecture, EnvironmentSpecification, NetworkConstraint, NetworkProtocol,
    OSFamily, OSRequirement,
)
from Task1.vt_client.client import VTClient
from Task1.vt_client.parser import VTReportParser

# Exact fields cited by the behavior agent and checked in the evidence graph.
PROTOCOL_FIELDS = {
    "dns": "event_counts.dns_lookups",
    "http": "event_counts.http_conversations",
    "tcp": "transport_counts.tcp",
    "udp": "transport_counts.udp",
}


def protocol_counts(summary: dict) -> dict[str, int | None]:
    """Read VT observation counts, leaving missing fields distinct from zero."""
    counts = {}
    for protocol, path in PROTOCOL_FIELDS.items():
        group, field = path.split(".")
        counts[protocol] = summary.get(group, {}).get(field)
    return counts


async def fetch_report(file_hash: str) -> dict:
    """Only query file metadata and sandbox observations. Never fetch a binary."""
    digest = file_hash.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", digest):
        raise ValueError("Expected a SHA-256, SHA-1 or MD5 file hash")
    env_path = Path(__file__).resolve().parents[1] / ".env"
    key = os.getenv("VT_API_KEY") or dotenv_values(env_path).get("VT_API_KEY")
    if not key:
        raise ValueError("Set VT_API_KEY in Task1/.env or the environment")
    async with VTClient(VTConfig(api_key=key)) as client:
        raw = await client.get_full_report(digest)
    file = raw["file_report"]["data"]
    field = {32: "md5", 40: "sha1", 64: "sha256"}[len(digest)]
    if (file["id"] if field == "sha256" else file["attributes"].get(field)) != digest:
        raise ValueError("VirusTotal returned a different file identifier")
    return raw


def summarize(raw: dict) -> tuple[dict, EnvironmentSpecification]:
    """Return local VT facts and the requirements for isolated ELF/Linux training.

    Linux and isolation define the training scope. The architecture and protocol
    observations come from the report, independent of deployment capabilities.
    """
    parsed = VTReportParser().parse(raw)
    if not re.fullmatch(r"[a-fA-F0-9]{64}", parsed.file_hash):
        raise ValueError("VT file report must contain a valid SHA-256 id")
    static = parsed.static_info
    magic = (static.magic or "").lower()
    if "elf" not in magic and "elf" not in (static.type_description or "").lower():
        raise ValueError("Linux training analysis currently accepts ELF reports")
    arch = Architecture.UNKNOWN
    for pattern, value in (
        (r"aarch64|arm64", Architecture.ARM64),
        (r"x86-64|x86_64|amd64", Architecture.X64),
        (r"80386|i386", Architecture.X86),
        (r"\barm\b", Architecture.ARM),
    ):
        if re.search(pattern, magic):
            arch = value
            break

    counts, transport = Counter(), Counter()
    report_observations = []
    techniques = set()
    for behavior in parsed.behavior_info:
        events = {field: len(getattr(behavior, field) or []) for field in (
            "dns_lookups", "http_conversations", "ip_traffic", "files_written",
            "files_deleted", "command_executions",
        )}
        counts.update(events)
        connections = Counter()
        for connection in behavior.ip_traffic or []:
            protocol = str(connection.get("transport_layer_protocol", "")).lower()
            connections[protocol if protocol in ("tcp", "udp") else "other"] += 1
        transport.update(connections)
        observed = protocol_counts({"event_counts": events, "transport_counts": connections})
        report_observations.append({
            "protocols": {name: count or 0 for name, count in observed.items()},
            "files_written": events["files_written"],
        })
        for entry in behavior.mitre_attack_techniques or []:
            if isinstance(entry, dict) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", str(entry.get("id"))):
                techniques.add(entry["id"])

    summary = {
        "sha256": parsed.file_hash,
        "file_type": static.type_description,
        "magic": static.magic,
        "threat_label": parsed.threat_intel_info.threat_label,
        "analysis_stats": parsed.threat_intel_info.last_analysis_stats,
        "sandboxes": [b.sandbox_name for b in parsed.behavior_info],
        "event_counts": dict(counts),
        "transport_counts": dict(transport),
        "report_observations": report_observations,
        "mitre_techniques": sorted(techniques),
        "has_more_reports": bool((raw.get("behaviors") or {}).get("links", {}).get("next")),
    }
    protocols = [NetworkProtocol(name) for name, count in protocol_counts(summary).items() if count]
    spec = EnvironmentSpecification(
        sample_hash=parsed.file_hash,
        os_requirements=OSRequirement(family=OSFamily.LINUX, architecture=arch),
        network_constraints=NetworkConstraint(requires_internet=False, protocols=protocols),
    )
    return summary, spec


def agent_inputs(summary: dict, spec: EnvironmentSpecification) -> tuple[dict, dict, dict]:
    """Restrict model input to typed facts. Raw strings and endpoints stay local."""
    static = {
        "format": "ELF",
        "architecture": spec.os_requirements.architecture.value,
        "gnu_linux_header": "gnu/linux" in (summary["magic"] or "").lower(),
    }
    behavior = {
        "sandbox_reports": len(summary["sandboxes"]),
        "event_counts": summary["event_counts"],
        "transport_counts": summary["transport_counts"],
    }
    stats = summary["analysis_stats"] or {}
    threat = {
        "engine_counts": {key: stats[key] for key in ("malicious", "suspicious", "undetected")
                          if type(stats.get(key)) is int},
        "linux_sandbox": any("linux" in name.lower() for name in summary["sandboxes"]),
        "mitre_ids": summary["mitre_techniques"],
    }
    return static, behavior, threat
