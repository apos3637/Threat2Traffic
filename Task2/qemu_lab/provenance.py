"""Join verified evidence paths to the local services, links and capture frames."""

from collections import defaultdict
from pathlib import Path
import re

from Task1.vt_client.summary import PROTOCOL_FIELDS as FIELDS
from Task2.iac import provenance
from Task2.iac.artifacts import read, require, same_json
from Task2.iac.provenance import check_graph  # public compatibility import
from .context import planning_evidence


def profile_metadata(profile):
    return {"hardware_profile": {k: getattr(profile, k) for k in
            ("os_family", "architecture", "machine", "accelerator", "vcpus", "memory_mb", "disk_gib")}}


def snapshot(raw, summary, observed, profile):
    return provenance.extend(provenance.snapshot(raw, summary, observed), profile_metadata(profile))


def trace(folder: Path, resolved: dict, *, status="generated"):
    from Task2.platforms.qemu import Adapter
    return provenance.trace(Adapter(), folder, resolved, status=status)


def trace_details(folder: Path, resolved: dict, paths: dict, *, status: str) -> dict:
    def load(name):
        return read(folder, name + ".json")

    summary, design, inputs = load("analysis"), load("requirements"), load("inputs")
    adaptive = "design_version" in inputs
    by_id = {s.get("id", s["protocol"]): s for s in design["services"]}
    selected = {s["protocol"] for s in by_id.values()}
    if adaptive:
        require(same_json(inputs["evidence"], planning_evidence(summary, paths)),
                "Design evidence differs from accepted analysis")
        require(inputs["evidence_source"] == (summary.get("backend") or "spec"),
                "Incorrect design evidence source")
    refs = defaultdict(list)
    if summary.get("backend") in ("codex", "openai"):
        graph = load("graph")
        for n in graph["nodes"]:
            if n["id"] not in paths:
                continue
            cid = n["id"]
            path = paths[cid]
            refs[path["category"]].append(cid)
            for protocol, field in FIELDS.items():
                if (path["category"] == "network_protocol" and field in path["fields"] and
                        re.search(r"\b" + protocol + r"\b", n["content"], re.I)):
                    refs[protocol].append(cid)
        for protocol in inputs["protocols"]:
            require(refs[protocol], f"No accepted {protocol} conclusion linked to {FIELDS[protocol]}")
        if inputs["write_evidence"]:
            require(any("event_counts.files_written" in paths[c]["fields"] for c in refs["file_system"]),
                    "Writable disk requires a grounded file-write observation")
        if adaptive:
            for svc in by_id.values():
                require(svc["evidence"] and set(svc["evidence"]) <= set(refs[svc["protocol"]]),
                        "The service citation does not support the chosen protocol")

    decisions = {}
    for name, node in resolved.items():
        kind = node["kind"]
        protocols = []
        services = []
        if kind == "service":
            services = [node.get("id", node["protocol"])]
            protocols = [node["protocol"]]
            origin = "qemu.services"
        elif kind == "link":
            services = design["segments"][node["slot"]]
            protocols = [by_id[k]["protocol"] for k in services]
            origin = f"qemu.segments[{node['slot']}]"
        elif kind == "package":
            services = [k for k, svc in by_id.items() if svc.get("runtime") == node["name"]]
            protocols = [v["protocol"] for v in resolved.values() if
                         v["kind"] == "service" and v["runtime"] == node["name"]]
            origin = "qemu.software"
        else:
            origin = "qemu.hardware + qemu.scratch_mib"
        ids = ([c for k in services for c in by_id[k]["evidence"]] if adaptive
               else [c for p in protocols for c in refs[p]])
        if kind == "machine":
            ids += refs["os_version"] + refs["os_architecture"]
            if node["scratch_mib"]:
                ids += refs["file_system"]
        if kind == "package":
            if node["name"] in ("iproute2", "python3"):
                ids += refs["os_version"] + refs["os_architecture"]
            if node["name"] in inputs["required_software"] + inputs["optional_software"]:
                ids += refs["software_dependency"] + refs["runtime_dependency"]
        decisions["terraform_data." + name] = {
            "kind": kind, "spec_field": origin, "conclusions": sorted(set(ids)),
            "approved_input": node, "protocols": protocols,
        }
        if adaptive:
            row = decisions["terraform_data." + name]
            row["service_ids"] = services
            if kind == "service":
                row["decision"] = by_id[node["id"]]["reason"]
    decisions["terraform_data.capture"] = {"kind": "capture", "source": "QEMU adapter",
                                            "depends_on": sorted(decisions)}
    data = {"resources": decisions,
            "protocol_decisions": {
                p: {"field": field, "observed": summary.get(field.split(".")[0], {}).get(field.split(".")[1], 0)
                    if "event_counts" in summary else None, "conclusions": refs[p],
                    "selected": p in selected} for p, field in FIELDS.items()
            },
            "design_basis": design["rationale"], "hardware_origin": "sources.json#hardware_profile",
            "isolation": "QEMU internal hub pairs only, no uplink", "synthetic": True}
    if adaptive:
        data.update(hardware_origin="Agent choice within profile limits", capacity=inputs["capacity"],
                    selected_hardware=design["hardware"], omitted=design["omitted"],
                    report_observations=inputs["evidence"]["reports"])
    if status == "completed":
        guest = load("guest")
        for row in decisions.values():
            if row["kind"] in ("link", "service"):
                node = row["approved_input"]
                slot = node.get("slot", node.get("link"))
                link = next(link for link in guest["links"] if link["slot"] == slot)
                row["pcap"] = link["file"]
                row["frames"] = {p: link["frames"][p] for p in row["protocols"]}
            elif row["kind"] == "package":
                row["installed"] = next(e for e in guest["events"] if e["event"] == "package"
                                        and e["name"] == row["approved_input"]["name"])
    return data
