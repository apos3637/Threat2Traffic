"""A partial, non-executable view of a rejected QEMU design or Terraform file."""

import re

from .planning import IMPLEMENTATIONS, PACKAGES

_LABEL = re.compile(r"[a-z][a-z0-9_]{0,39}")
_REFERENCE = re.compile(
    r"\$\{(?:terraform_data\.[a-z][a-z0-9_]{0,39}\.(?:input|output)(?:\.(?:slot|name))?"
    r"|var\.lab\.(?:vcpus|memory_mb|disk_gib|scratch_mib|services\.[a-z][a-z0-9_]{0,31}\.(?:requests|port)))\}"
)
_NUMBERS = {"vcpus", "memory_mb", "disk_gib", "scratch_mib", "requests", "port", "slot"}
_FIELDS = {"kind", "name", "id", "protocol", "link", "runtime"} | _NUMBERS


def _object(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value[:32] if isinstance(value, list) else []


def _literal(key, value):
    if key in _NUMBERS and type(value) is int and abs(value) <= 1_000_000:
        return value
    if not isinstance(value, str):
        return None
    if ((key == "kind" and value in ("service", "link", "package", "machine"))
            or (key == "id" and _LABEL.fullmatch(value))
            or (key == "protocol" and value in IMPLEMENTATIONS)
            or (key in ("runtime", "name") and value in PACKAGES)
            or (key in _NUMBERS | {"link", "runtime"} and _REFERENCE.fullmatch(value))):
        return value
    return None


def _fields(obj):
    return {k: _literal(k, v) for k, v in _object(obj).items() if k in _FIELDS}


def repair_document(filename, doc, inputs):
    """Keep structural mistakes and static edges, excluding prose, commands and providers."""
    if filename == "requirements.json":
        result = {}
        if "scratch_mib" in doc:
            result["scratch_mib"] = _literal("scratch_mib", doc["scratch_mib"])
        if "hardware" in doc:
            result["hardware"] = _fields(doc["hardware"])
        if "software" in doc:
            result["software"] = [_literal("name", name) for name in _list(doc["software"])]
        if "services" in doc:
            result["services"] = [_fields(service) for service in _list(doc["services"])]
        if "segments" in doc:
            result["segments"] = [[_literal("id", name) for name in _list(group)]
                                  for group in _list(doc["segments"])]
        return result

    safe = {}
    nodes = _object(_object(doc.get("resource")).get("terraform_data"))
    for label, body in list(nodes.items())[:32]:
        if not _LABEL.fullmatch(label):
            continue
        if label == "capture":
            edges = _object(_object(body).get("triggers_replace"))
            safe[label] = {"triggers_replace": {k: _literal("link", v) for k, v in list(edges.items())[:32]
                                                if _LABEL.fullmatch(k)}}
        else:
            safe[label] = {"input": _fields(_object(body).get("input"))}
    result = {"resource": {"terraform_data": safe}} if "resource" in doc else {}
    if doc.get("terraform") == {"required_version": ">= 1.4.0"}:
        result["terraform"] = doc["terraform"]
    if doc.get("variable") == {"lab": {"type": "any"}}:
        result["variable"] = doc["variable"]
    return result
