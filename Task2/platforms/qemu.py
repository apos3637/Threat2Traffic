"""Apple Silicon QEMU/HVF adapter for a disposable, offline Ubuntu guest."""

from pathlib import Path
import shutil

from Task2.iac.adapter import PlatformAdapter
from Task2.iac.analysis import Analysis
from Task2.iac.artifacts import digest, read, require
from Task2.qemu_lab import contract, feedback, planning, prompts, provenance
from Task2.qemu_lab.software import WHEELS, stage_wheels
from Task2.validators.qemu_hvf import QemuProfile

RUNNERS = ("run_vm.py", "probe.py")
RUNTIME = Path(contract.__file__).parent


class Adapter(PlatformAdapter[QemuProfile]):
    name = "qemu"
    design_prompt = prompts.DESIGN
    terraform_prompt = prompts.TERRAFORM
    review_guidance = prompts.REVIEW
    apply_stage = "capture"
    supports_replay = True
    retry_after_apply = True

    load_profile = staticmethod(QemuProfile.load)
    source_metadata = staticmethod(provenance.profile_metadata)
    check_design = staticmethod(contract.check_design)
    repair_document = staticmethod(feedback.repair_document)
    parameters = staticmethod(contract.parameters)
    validate_iac = staticmethod(contract.validate_iac)
    check_plan = staticmethod(contract.check_plan)
    trace_details = staticmethod(provenance.trace_details)

    def build_inputs(self, profile: QemuProfile, analysis: Analysis) -> dict:
        base = contract.build_inputs(profile, analysis.spec, analysis.summary,
                                     writable=analysis.file_writes, adaptive=True)
        return planning.constraints(base, analysis)

    def replay_inputs(self, profile, analysis, previous):
        if "design_version" in previous:
            return self.build_inputs(profile, analysis)
        return contract.build_inputs(profile, analysis.spec, analysis.summary, writable=analysis.file_writes)

    def spec_extension(self, design, inputs):
        if "design_version" in inputs:
            return {"design_version": inputs["design_version"], **design}
        hardware = {k: inputs[k] for k in ("vcpus", "memory_mb", "disk_gib")}
        return {"hardware": hardware, **design}

    def terraform_context(self, design, inputs):
        if "design_version" in inputs:
            # No graph identifiers, operator prose or raw observations in the code prompt.
            return {**design["hardware"], "scratch_mib": design["scratch_mib"],
                    "software": design["software"], "segments": design["segments"],
                    "services": [{k: svc[k] for k in ("id", "protocol", "runtime", "port", "requests")}
                                 for svc in design["services"]]}
        return {**self.spec_extension(design, inputs)["hardware"],
                **super().terraform_context(design, inputs)}

    def stage(self, folder, resolved, tools, *, offline):
        packages = [n["name"] for n in resolved.values() if n["kind"] == "package"]
        stage_wheels(packages, tools, folder, offline=offline)
        for filename in RUNNERS:
            shutil.copyfile(RUNTIME / filename, folder / filename)
        return [*RUNNERS, *(p.name for p in folder.glob("*.whl"))]

    def check_runtime(self, folder, resolved):
        for name in RUNNERS:
            trusted = {digest(RUNTIME / name)}
            if name == "probe.py" and "design_version" not in read(folder, "inputs.json"):
                # Historical captures used the original pinned offline probe.
                trusted.add("aaa5d5ad93d1b4564fbedf928a52a7f7f5bcb8ab94a6f3a2a289e451309ee1ef")
            require(digest(folder / name) in trusted, "Runner differs from trusted source")
        packages = {n["name"] for n in resolved.values() if n["kind"] == "package"}
        wheels = {Path(WHEELS[p][0]).name: WHEELS[p][1] for p in packages & WHEELS.keys()}
        approved = read(folder, "approved.json")["artifacts"]
        require({name: sha for name, sha in approved.items() if name.endswith(".whl")} == wheels
                and all(name in approved for name in RUNNERS), "Untrusted runtime dependencies")

    def check_apply(self):
        require(shutil.which("tshark") and shutil.which("mergecap"),
                "Install Wireshark CLI tools before applying")

    def verify_apply(self, folder, design):
        from Task2.qemu_lab.evidence import verify_capture
        return {**verify_capture(folder, design), "bidirectional_checks": True,
                "guest_inventory_verified": True, "powered_off": True}

    def review_evidence(self, inputs, resolved):
        return {"inputs": inputs, "resources": resolved}

    def failure_evidence(self, folder):
        serial = folder / "serial.log"
        log = serial.read_text(errors="replace") if serial.exists() else ""
        return {"guest_completed": "LAB_COMPLETED" in log, "powered_off": "Power down" in log,
                "guest_errors": [key for key in ("TimeoutError", "OSError", "ModuleNotFoundError",
                                                 "PermissionError", "Address already in use") if key in log]}

    def result_details(self, folder, *, measurements):
        design = read(folder, "requirements.json")
        selected = sorted({svc["protocol"] for svc in design["services"]})
        return {"synthetic": True, "baseline": False, "probes": selected,
                "software": design["software"], "services": design["services"], "segments": design["segments"],
                "scratch_mib": design["scratch_mib"],
                "terraform_resources": len(read(folder, "approved.json")["resources"]) + 1,
                **(measurements or {})}

    def accepts_legacy(self, folder):
        return ("qemu" in read(folder, "spec.json")
                and "platform.json" not in read(folder, "approved.json")["artifacts"]
                and all((folder / name).is_file() for name in RUNNERS))
