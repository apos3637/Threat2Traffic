"""Validate the two Codex outputs. This module never renders Terraform."""

import json
import re

from Task1.spec_extractor.models import EnvironmentSpecification
from Task1.vt_client.summary import protocol_counts
from Task2.iac.adapter import ConstraintViolation, check_field
from Task2.iac.artifacts import require
from Task2.validators.qemu_hvf import QemuProfile, check_requirements
from . import planning
from .planning import PACKAGES, fields

LEGACY_RUNTIME = {"dns": "dnslib", "http": "h11", "tcp": "python3", "udp": "python3"}
LEGACY_LIMIT = 4
UBUNTU_RELEASE = "24.04"


def runtime_for(protocol, software):
    """Recover the implicit runtime only for old artifacts without service IDs."""
    if protocol == "dns" and "dnspython" in software:
        return "dnspython"
    return LEGACY_RUNTIME[protocol]


def build_inputs(profile: QemuProfile, spec: EnvironmentSpecification, summary: dict,
                 *, writable: bool, adaptive=False) -> dict:
    """Only typed, non-identifying inputs may be sent to the lab planner."""
    require(re.fullmatch("[a-fA-F0-9]{64}", spec.sample_hash), "A valid SHA-256 is required")
    require(profile.os_family == "linux", "The Ubuntu guest requires a Linux profile")
    disk = profile.disk_gib or 128
    require(disk >= 4, "At least 4 GiB of virtual disk is required")
    errors = check_requirements(profile, disk * 2**30, spec, ubuntu_release=UBUNTU_RELEASE)
    require(not errors, " / ".join(errors))
    network = spec.network_constraints
    require(not (network.requires_internet or network.uses_proxy or network.uses_tor),
            "This lab has no Internet, proxy or Tor connectivity")
    require(not (network.domains or network.ip_addresses or network.endpoints or network.dns_servers),
            "The isolated lab cannot implement explicit endpoints or DNS servers")
    protocols = sorted({p.value for p in network.protocols})
    require(protocols and set(protocols) <= planning.IMPLEMENTATIONS.keys(),
            "Need one or more confirmed protocols from dns/http/tcp/udp. No synthetic fallback.")
    # Preserve the input shape used by historical replay manifests.
    mandatory = {}
    if network.required_protocols is not None:
        required_protocols = sorted({p.value for p in network.required_protocols})
        require(set(required_protocols) <= set(protocols), "Required protocol is absent from confirmed protocols")
        mandatory["required_protocols"] = required_protocols
    if spec.hardware_profile.requires_temporary_storage:
        require(adaptive or writable, "Required temporary storage needs file-write evidence in legacy designs")
        mandatory["requires_temporary_storage"] = True
    required, optional = set(), set()
    for dep in spec.software_dependencies:
        require(isinstance(dep.name, str) and type(dep.required) is bool, "Invalid software dependency")
        name = dep.name.lower()
        if name == "python":
            name = "python3"
        if name not in PACKAGES or dep.version_constraint:
            require(not dep.required, "Unsupported required software or version constraint in Task1 spec")
            continue
        (required if dep.required else optional).add(name)

    # VT records are counts of observations, not packets or a replay schedule.
    events, transport = summary.get("event_counts", {}), summary.get("transport_counts", {})
    counts = protocol_counts(summary)
    if events or transport:
        require(all(type(counts[p]) is int and counts[p] > 0 for p in protocols),
                "Each selected protocol must have positive VT evidence")
    ports = network.ports
    require(all(any(planning.supports_port(p, port) for p in protocols) if adaptive else
                type(port) is int and (port in (53, 80) or 9000 <= port <= 9099) for port in ports),
            "An explicit port is outside the isolated service range")
    return {
        "guest": f"ubuntu-{UBUNTU_RELEASE}-arm64", "vcpus": profile.vcpus, "memory_mb": profile.memory_mb,
        "disk_gib": disk, "write_evidence": bool(writable),
        "protocols": protocols, "observations": {p: counts[p] for p in protocols},
        "required_software": sorted(required), "optional_software": sorted(optional - required),
        "required_ports": sorted(set(ports)),
        **mandatory,
    }


def check_design(design: dict, inputs: dict) -> None:
    if "design_version" in inputs:
        return planning.check_design(design, inputs)
    # Legacy pre-versioned designs remain verifiable for published experiments.
    require(all(type(inputs.get(k)) is int and inputs[k] > 0 for k in ("vcpus", "memory_mb", "disk_gib"))
            and inputs["disk_gib"] >= 4, "Hardware must use positive integers and a disk of at least 4 GiB")
    require(type(inputs["write_evidence"]) is bool, "Invalid storage requirement")
    require(type(inputs["protocols"]) is list and inputs["protocols"]
            and inputs["protocols"] == sorted(set(inputs["protocols"]))
            and set(inputs["protocols"]) <= LEGACY_RUNTIME.keys(), "Invalid training protocols")
    require(all(n is None or type(n) is int and n > 0 for n in inputs["observations"].values()),
            "Invalid observation count")
    fields(design, "software segments services scratch_mib rationale", "requirements")
    require(type(design["rationale"]) is str and 1 <= len(design["rationale"]) <= 800,
            "Provide a short design rationale")
    scratch = design["scratch_mib"]
    require(type(scratch) is int and (scratch in (8, 16, 32, 64) if inputs["write_evidence"] else scratch == 0),
            "Use bounded temporary storage only for confirmed file writes")
    protocols = inputs["protocols"]
    segments = design["segments"]
    require(type(segments) is list and all(type(s) is list and s for s in segments),
            "segments must be nonempty lists of protocols")
    flat = [p for group in segments for p in group]
    require(all(type(p) is str for p in flat) and sorted(flat) == protocols,
            "Each confirmed protocol must occur in exactly one segment")
    software = design["software"]
    require(type(software) is list and all(type(p) is str for p in software),
            "Expected a list of software names")
    if "dns" in protocols:
        require(len(set(software) & {"dnslib", "dnspython"}) == 1, "Choose one DNS implementation")
    needed = {"python3", "iproute2", *inputs["required_software"], *(runtime_for(p, software) for p in protocols)}
    require(needed <= set(software) <= (needed | set(inputs["optional_software"])) & PACKAGES
            and len(set(software)) == len(software), "Check required packages and service runtimes")
    require(type(design["services"]) is list, "services must be a list")
    services = {}
    for svc in design["services"]:
        fields(svc, "protocol port requests", "service")
        p, port, n = svc["protocol"], svc["port"], svc["requests"]
        require(type(p) is str and p in protocols and p not in services, "Only one service per approved protocol")
        fixed = {"dns": 53, "http": 80}.get(p)
        require(type(port) is int and (port == fixed if fixed else 9000 <= port <= 9099),
                "Use DNS 53, HTTP 80 and generic ports 9000..9099")
        maximum = min(LEGACY_LIMIT, inputs["observations"][p] or 1)
        require(type(n) is int and 1 <= n <= maximum, "Invalid number of synthetic exchanges")
        services[p] = svc
    require(sorted(services) == protocols, "Cover every confirmed protocol")
    require(set(inputs["required_ports"]) <= {s["port"] for s in services.values()},
            "Missing a required lab port")


def parameters(design, inputs):
    """Supply typed Terraform inputs separately. Never edit model-authored source."""
    check_design(design, inputs)
    hardware = design.get("hardware") or {key: inputs[key] for key in ("vcpus", "memory_mb", "disk_gib")}
    return {"lab": {
        **hardware, "scratch_mib": design["scratch_mib"],
        "services": {s.get("id", s["protocol"]): {"port": s["port"], "requests": s["requests"]}
                     for s in design["services"]},
    }}


def validate_iac(doc: dict, design: dict, inputs: dict) -> dict:
    """Allow only typed resource inputs, static resource edges and one fixed runner.

    Every key and every Terraform expression is checked before the file can reach
    terraform init. Return the exact expected, resolved triggers for plan attestation.
    """
    params = parameters(design, inputs)["lab"]
    fields(doc, "terraform variable resource", "Terraform document", path="$")
    check_field(doc["terraform"] == {"required_version": ">= 1.4.0"}, "Require Terraform >= 1.4.0", location="$.terraform.required_version")
    check_field(doc["variable"] == {"lab": {"type": "any"}}, "Declare only the input variable lab of type any", location="$.variable.lab")
    fields(doc["resource"], "terraform_data", "resource types", path="$.resource")
    nodes = doc["resource"]["terraform_data"]
    check_field(type(nodes) is dict and "capture" in nodes, "Missing terraform_data.capture", location="$.resource.terraform_data.capture")
    check_field(all(re.fullmatch("[a-z][a-z0-9_]{0,39}", name) for name in nodes), "Invalid resource label", location="$.resource.terraform_data")
    capture = nodes["capture"]
    capture_path = "$.resource.terraform_data.capture"
    runner_path = capture_path + ".provisioner.local-exec"
    fields(capture, "triggers_replace provisioner", "capture", path=capture_path)
    fields(capture["provisioner"], "local-exec", "capture provisioner", path=capture_path + ".provisioner")
    runner = capture["provisioner"]["local-exec"]
    fields(runner, "interpreter command environment", "local-exec", path=runner_path)
    check_field(runner["interpreter"] == ["/usr/bin/env", "python3", "-I"] and runner["command"] == "run_vm.py"
            and runner["environment"] == {"LAB_CONFIG": "${jsonencode(self.triggers_replace)}"},
            "Only the bundled isolated Python runner is permitted", location=runner_path)
    refs = capture["triggers_replace"]
    check_field(type(refs) is dict and set(refs) == nodes.keys() - {"capture"},
            "capture must depend on every other resource by its label", location=f"{capture_path}.triggers_replace")

    adaptive = "design_version" in inputs
    expected = {s.get("id", s["protocol"]): s for s in design["services"]}
    vm, packages, links, services = [], {}, {}, {}
    resolved = {}
    for name, ref in refs.items():
        node_path = f"$.resource.terraform_data.{name}"
        location = node_path + ".input"
        check_field(ref == "${terraform_data." + name + ".input}", "Use an exact terraform_data input reference", location=f"{capture_path}.triggers_replace.{name}")
        fields(nodes[name], "input", "declarative node", path=node_path)
        check_field(type(nodes[name]["input"]) is dict, "Resource input must be an object", location=location)
        data = dict(nodes[name]["input"])
        kind = data.get("kind")
        if kind == "machine":
            fields(data, "kind vcpus memory_mb disk_gib scratch_mib", "machine", path=location)
            for key in ("vcpus", "memory_mb", "disk_gib", "scratch_mib"):
                check_field(data[key] == "${var.lab." + key + "}", "Machine fields must reference var.lab",
                            location=f"{location}.{key}", error_type="reference")
                data[key] = params[key]
            vm.append(name)
        elif kind == "package":
            fields(data, "kind name", "package", path=location)
            package = data["name"]
            check_field(type(package) is str and package in design["software"] and package not in packages,
                    "Unapproved or duplicate package", location=f"{location}.name")
            packages[package] = name
        elif kind == "link":
            fields(data, "kind slot", "link", path=location)
            slot = data["slot"]
            check_field(type(slot) is int and 0 <= slot < len(design["segments"]) and slot not in links,
                    "Use one unique zero-based slot per segment", location=f"{location}.slot")
            links[slot] = name
        elif kind == "service":
            fields(data, "kind protocol port requests link runtime" + (" id" if adaptive else ""), "service", path=location)
            key = data.get("id", data["protocol"])
            check_field(type(key) is str and key in expected and key not in services
                    and data["protocol"] == expected[key]["protocol"], "Unexpected or duplicate service", location=location)
            services[key] = name
        else:
            raise ConstraintViolation("Unknown resource kind", location=f"{location}.kind",
                                      error_type="schema", hint="Use only machine, package, link or service.")
        resolved[name] = data
    check_field(len(vm) == 1 and services.keys() == expected.keys() and
            set(packages) == set(design["software"]) and len(links) == len(design["segments"]),
            "Incomplete resource graph", location="$.resource.terraform_data")
    for p, svc in expected.items():
        data = resolved[services[p]]
        location = f"$.resource.terraform_data.{services[p]}.input"
        for key in ("port", "requests"):
            check_field(data[key] == "${var.lab.services." + p + "." + key + "}",
                        "Service port and requests must reference var.lab.services.SERVICE_ID",
                        location=f"{location}.{key}", error_type="reference",
                        hint=f"Reference var.lab.services.{p}.{key} for this service.")
            data[key] = params["services"][p][key]
        slot = next(i for i, group in enumerate(design["segments"]) if p in group)
        check_field(data["link"] == "${terraform_data." + links[slot] + ".input.slot}",
                    "Check service link edge", location=f"{location}.link", error_type="reference",
                    hint="Reference the link node for this service's segment via .input.slot.")
        runtime = svc["runtime"] if adaptive else runtime_for(p, design["software"])
        check_field(data["runtime"] == "${terraform_data." + packages[runtime] + ".input.name}",
                    "Check service runtime edge", location=f"{location}.runtime", error_type="reference",
                    hint="Reference the selected runtime package node via .input.name.")
        data.update(link=slot, runtime=runtime)
    return resolved


def check_plan(plan: dict, resolved: dict) -> None:
    records = plan["planned_values"]["root_module"]["resources"]
    require(len(records) == len(resolved) + 1, "Unexpected Terraform resource count")
    expected = {**resolved, "capture": resolved}
    for resource in records:
        name = resource["name"]
        require(name in expected and resource["address"] == "terraform_data." + name and
                resource["provider_name"] == "terraform.io/builtin/terraform",
                "Unexpected resource or provider")
        field = "triggers_replace" if name == "capture" else "input"
        require(json.dumps(resource["values"].get(field), sort_keys=True) == json.dumps(expected.pop(name), sort_keys=True),
                "Terraform plan differs from approved graph")
    require(not expected, "Missing resources")
