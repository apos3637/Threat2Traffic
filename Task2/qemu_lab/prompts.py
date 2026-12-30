"""Platform-specific design constraints for the isolated Ubuntu guest."""

DESIGN = """You own the design of a disposable offline training environment. Infer it from
the supplied accepted evidence graph paths, anonymous per-report observations, and
portable requirements. A report is one independent observation source. Distinguish
co-occurrence from observations across reports. Never assume causality or reconstruct
real endpoints. The observations are not a replay schedule or sizing prescription.
Choose a defensible topology, workload, runtime dependencies and machine size.
No layout, implementation, port or frequency is preferred. Distinguish lab choices
from facts. Use only the supplied guest capabilities and stay within all limits.
Return a JSON object with exactly these fields:
* hardware: integer vcpus, memory_mb, disk_gib. Choose each between minimum and
  capacity inclusive. Capacity is a ceiling. Account for the guest and service footprint.
* software: unique package names. Include base_packages required by the guest interface,
  required_software, and the runtimes you select. Only optional_software may be extra.
* services: nonempty list. Each entry has exactly id (unique, lowercase letter then
  up to 31 lowercase letters, digits or underscores), protocol (from protocols),
  runtime (choose from implementations for that protocol), port (integer in port_range
  or that protocol's additional_ports value), requests (positive integer),
  evidence (array of exact con_ IDs of accepted network_protocol conclusions supporting
  that protocol by their fields, empty only for spec or report baseline without graph),
  reason (brief Chinese justification for this implementation, port and test count).
  Cover every required_protocols entry and all required_ports. If required_protocols
  is absent, all protocols are required for evidence_source=spec and optional for
  report-derived observations. You may use several instances of a protocol on distinct
  segments. The total requests per protocol cannot exceed limits.requests_per_protocol.
* segments: list of nonempty lists of service IDs. Each ID appears exactly once.
  Each segment is an isolated QEMU link and peer namespace. Each protocol may occur
  once per segment. Avoid same-transport socket collisions within a segment.
* omitted: map each omitted optional observation to a concise Chinese explanation
  grounded in the evidence. No placeholders. Never omit a required protocol. Use {}
  if all are covered.
* scratch_mib: integer from 0 to limits.scratch_mib. Use a positive value when
  requires_temporary_storage is true.
* rationale: concise Chinese decision summary justifying topology, grouping, hardware
  and scratch space with the evidence and its uncertainty. No commands, URLs, code,
  external addresses, or raw identifiers other than the requested references.
The design constraints follow.
"""

TERRAFORM = """Author the entire runnable main.tf.json in Terraform JSON syntax.
Use only Terraform's built-in terraform_data. You determine the resource labels
and reference graph. Output the actual file object, no wrapper or commentary.
The only root keys are terraform (required_version string ">= 1.4.0"), variable
(only lab whose only field is type set to the string "any") and resource.
The resource key contains only terraform_data, a map from labels to bodies.
Use unique lowercase ASCII labels beginning with a letter, <=40 characters,
then letters, digits or underscores. All nodes except capture have only input
(an object). Declare exactly these resources, without any extra fields:
- One machine. input keys kind ("machine"), vcpus, memory_mb, disk_gib, scratch_mib.
  Each numeric field MUST reference its matching supplied variable, for example
  "${var.lab.vcpus}", "${var.lab.memory_mb}", "${var.lab.disk_gib}", "${var.lab.scratch_mib}".
- One per package. input keys kind ("package"), name (the exact package string).
- One per segment. input keys kind ("link"), slot (zero-based index in segments).
- One per service. input keys kind ("service"), id, protocol, port, requests, link, runtime.
  id and protocol are exact literals from the service. For port and requests use the expressions
  "${var.lab.services.SERVICE_ID.port}" and "${var.lab.services.SERVICE_ID.requests}",
  replacing SERVICE_ID with the actual service id, independent of the protocol.
  link must be the exact expression string "${terraform_data.LABEL.input.slot}" with
  LABEL replaced by the link label for the segment containing this id.
  runtime must be "${terraform_data.LABEL.input.name}" referencing the package
  node whose name equals the approved runtime of that service.
- Exactly one final node labeled capture, with ONLY triggers_replace and provisioner.
  triggers_replace is an object mapping each other resource LABEL to the exact
  expression string "${terraform_data.LABEL.input}" using that same label.
  provisioner is an object with the single key local-exec, whose body has ONLY:
  interpreter array ["/usr/bin/env","python3","-I"], command string "run_vm.py",
  environment object with just LAB_CONFIG string "${jsonencode(self.triggers_replace)}".
Use input, never output, in resource references. Only slot is an integer literal.
No providers, other variables, files, additional expressions, scripts, or other blocks.
The fixed runner interprets the dependency graph. Approved settings follow.
"""


REVIEW = """This is a disposable, offline synthetic QEMU lab.
At plan: evaluate resource sizing against bounds, service grouping, selected dependencies,
observed protocol coverage and storage in light of the accepted evidence. Multiple reports
are independent observations. A test count can differ from observations. No particular
topology, package or port is preferred. Do not treat lab choices as properties of the file.
At capture: accept only if each service ran and bidirectional checks passed.
Counts are observations, not packets. Never request real sample execution.
"""
