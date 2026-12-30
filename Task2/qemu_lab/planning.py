"""Bounded choices for a synthetic lab. The model supplies the design, not executable commands."""

import re
from collections import Counter

from Task1.vt_client.summary import PROTOCOL_FIELDS
from Task2.iac.adapter import check_field
from Task2.iac.artifacts import require, same_json
from .probe import RUNTIMES as IMPLEMENTATIONS
from .software import WHEELS

BASE = {"python3", "iproute2"}
PACKAGES = BASE | WHEELS.keys()
LIMITS = {"segments": 4, "services": 8, "requests_per_protocol": 4, "scratch_mib": 64}
SPECIAL_PORTS = {"dns": 53, "http": 80}
PORT_RANGE = (1024, 32767)
MINIMUM = {"vcpus": 1, "memory_mb": 1024, "disk_gib": 4}


def fields(obj, names, label, *, path=None):
    check_field(type(obj) is dict and set(obj) == set(names.split()), f"{label} must contain exactly {names}",
                location=path or label, error_type="schema")


def supports_port(protocol, port):
    return type(port) is int and (PORT_RANGE[0] <= port <= PORT_RANGE[1] or port == SPECIAL_PORTS.get(protocol))


def choices(protocols):
    return {p: sorted(IMPLEMENTATIONS[p]) for p in protocols}


def constraints(base, analysis):
    """Translate local capacity into ranges. No service, package choice or grouping is made here."""
    from .context import planning_evidence

    hw = analysis.spec.hardware_profile
    minimum = {**MINIMUM, "memory_mb": max(MINIMUM["memory_mb"], hw.min_memory_mb or 0),
               "disk_gib": max(MINIMUM["disk_gib"], ((hw.min_disk_mb or 0) + 1023) // 1024)}
    capacity = {k: base[k] for k in minimum}
    require(all(capacity[k] >= minimum[k] for k in minimum), "Image or spec minimum exceeds profile")
    return {
        **{k: v for k, v in base.items() if k not in minimum},
        "design_version": 2,
        "minimum": minimum, "capacity": capacity, "limits": dict(LIMITS),
        "base_packages": sorted(BASE), "implementations": choices(base["protocols"]),
        "port_range": list(PORT_RANGE), "additional_ports": dict(SPECIAL_PORTS),
        "evidence": planning_evidence(analysis.summary, analysis.conclusions),
        "evidence_source": analysis.summary.get("backend") or "spec",
    }


def text_field(value, path, limit=500):
    check_field(type(value) is str and 0 < len(value.strip()) <= limit and len(value) <= limit,
            "Provide a concise design justification", location=path)


def valid_id(name):
    return isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,31}", name)


def check_references(service, inputs, path):
    citations = service["evidence"]
    check_field(type(citations) is list and all(type(c) is str for c in citations)
            and len(citations) == len(set(citations)), "Use unique conclusion IDs", location=path)
    if inputs["evidence_source"] in ("report", "spec"):
        check_field(not citations, "Do not fabricate citations without an evidence graph", location=path)
        return
    refs = inputs["evidence"]["conclusions"]
    field = PROTOCOL_FIELDS[service["protocol"]]
    check_field(citations and all(c in refs and refs[c]["category"] == "network_protocol"
                              and field in refs[c]["fields"] for c in citations),
            f"Cite accepted protocol conclusion IDs that reference {field}", location=path, error_type="reference")


def check_design(design, inputs):
    require(type(inputs["design_version"]) is int and inputs["design_version"] == 2, "Unknown design format")
    protocols = inputs["protocols"]
    require(type(protocols) is list and protocols and protocols == sorted(set(protocols))
            and set(protocols) <= IMPLEMENTATIONS.keys(), "Invalid protocols")
    require(inputs["evidence_source"] in ("codex", "openai", "report", "spec"), "Invalid evidence source")
    # Legacy bare specs express explicit requirements. Report counts alone are observations.
    required = inputs.get("required_protocols", protocols if inputs["evidence_source"] == "spec" else [])
    require(type(required) is list and all(p in protocols for p in required),
            "Required protocols must be confirmed protocols")
    require(same_json(inputs["limits"], LIMITS) and inputs["base_packages"] == sorted(BASE)
            and inputs["implementations"] == choices(protocols)
            and same_json(inputs["additional_ports"], SPECIAL_PORTS)
            and same_json(inputs["port_range"], list(PORT_RANGE)), "Changed platform capabilities")
    require(set(inputs["observations"]) == set(protocols) and all(
        (type(n) is int and n > 0) or (inputs["evidence_source"] == "spec" and n is None)
        for n in inputs["observations"].values()), "Each protocol needs positive evidence or an explicit spec")
    fields(design, "hardware software segments services omitted scratch_mib rationale", "design", path="$")
    text_field(design["rationale"], "$.rationale", 1200)
    fields(design["hardware"], "vcpus memory_mb disk_gib", "hardware", path="$.hardware")
    for key, floor in MINIMUM.items():
        lo, value, hi = inputs["minimum"][key], design["hardware"][key], inputs["capacity"][key]
        check_field(all(type(n) is int for n in (lo, value, hi)) and floor <= lo <= value <= hi,
                    f"{key} must respect image/spec minimum and profile capacity",
                    location=f"$.hardware.{key}", error_type="range")
    check_field(type(design["scratch_mib"]) is int and 0 <= design["scratch_mib"] <= LIMITS["scratch_mib"],
            "Temporary storage exceeds the limit", location="$.scratch_mib")
    check_field(not inputs.get("requires_temporary_storage") or design["scratch_mib"] > 0,
                "Provide positive scratch_mib for required temporary storage", location="$.scratch_mib")

    services, segments = design["services"], design["segments"]
    check_field(type(segments) is list and 1 <= len(segments) <= LIMITS["segments"]
            and all(type(group) is list and group for group in segments), "Invalid isolated segment count", location="$.segments")
    check_field(type(services) is list and 1 <= len(services) <= LIMITS["services"], "Invalid service count", location="$.services")
    ids, totals = {}, Counter()
    for index, svc in enumerate(services):
        path = f"$.services[{index}]"
        fields(svc, "id protocol runtime port requests evidence reason", "service", path=path)
        key, p = svc["id"], svc["protocol"]
        check_field(valid_id(key) and key not in ids, "Invalid or duplicate service id", location=f"{path}.id")
        check_field(p in protocols and type(svc["runtime"]) is str and svc["runtime"] in IMPLEMENTATIONS[p], "Unconfirmed protocol or unsupported runtime", location=f"{path}.runtime")
        check_field(supports_port(p, svc["port"]), "Unsupported isolated service port",
                    location=f"{path}.port", error_type="range")
        check_field(type(svc["requests"]) is int and svc["requests"] > 0, "Requests must be positive integers",
                    location=f"{path}.requests", error_type="range")
        totals[p] += svc["requests"]
        check_field(totals[p] <= LIMITS["requests_per_protocol"], "Synthetic test budget exceeded", location=f"{path}.requests")
        text_field(svc["reason"], f"{path}.reason")
        check_references(svc, inputs, f"{path}.evidence")
        ids[key] = svc

    omitted = design["omitted"]
    check_field(set(required) <= totals.keys(), "Required protocols cannot be omitted",
                location="$.services", hint="Provide a service for every required protocol.")
    check_field(type(omitted) is dict and omitted.keys() == set(protocols) - totals.keys(),
            "Explain each omitted protocol, and only those protocols", location="$.omitted")
    for reason in omitted.values():
        text_field(reason, "$.omitted")
        check_field(len({c for c in reason.casefold() if c.isalnum()}) >= 2,
                    "Explain omitted observations without placeholders", location="$.omitted")
    check_field(set(inputs["required_ports"]) <= {svc["port"] for svc in services}, "Missing required port",
                location="$.services", hint="Cover every required port using the approved service ranges.")
    flat = [key for segment in segments for key in segment]
    check_field(all(valid_id(i) for i in flat) and sorted(flat) == sorted(ids),
            "Each service id must be placed exactly once", location="$.segments")
    for segment in segments:
        transports = set()
        check_field(len({ids[k]["protocol"] for k in segment}) == len(segment),
                "Separate instances of a protocol must be on different segments", location="$.segments")
        for key in segment:
            svc = ids[key]
            binding = (svc["protocol"] in ("tcp", "http"), svc["port"])
            check_field(binding not in transports, "Two services bind the same socket on one segment", location="$.segments")
            transports.add(binding)

    software = design["software"]
    needed = BASE | set(inputs["required_software"]) | {s["runtime"] for s in services}
    check_field(type(software) is list and all(type(name) is str for name in software)
            and len(software) == len(set(software)) and needed <= set(software)
            <= (needed | set(inputs["optional_software"])) & PACKAGES,
            "Include only base, selected runtime and approved spec dependencies", location="$.software")
