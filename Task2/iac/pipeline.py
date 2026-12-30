"""Platform-independent orchestration from a report to a reviewed Terraform plan."""

import asyncio
from pathlib import Path
import shutil
import subprocess
import tempfile

from Task1.spec_extractor.models import EnvironmentSpecification
from Task1.utils.codex_client import CodexClient
from . import analysis, operations, synthesis
from .adapter import PlatformAdapter
from .artifacts import (
    GENERATED_FILES, OPTIONAL_FILES, ROOT, RUN_MARKERS, SOURCE_FILES, check_approval, digest,
    identity, preflight, read, require, same_json, seal_review, write_json,
)
from .provenance import extend, trace
from .terraform import Terraform, failure_diagnostic


class Pipeline:
    def __init__(self, adapter: PlatformAdapter, *, root: Path = ROOT,
                 client_factory=CodexClient, operator=None, max_repairs=synthesis.DEFAULT_MAX_REPAIRS):
        require(type(max_repairs) is int and max_repairs >= 0, "Invalid repair budget")
        self.adapter = adapter
        self.root = root.resolve()
        self.client_factory = client_factory
        self.operator = operator or self._review
        self.max_repairs = max_repairs

    def _review(self, folder, stage, evidence, *, can_revise=False):
        return operations.review(self.adapter, folder, stage, evidence, can_revise=can_revise,
                                 client_factory=self.client_factory)

    def _synthesize(self, folder, inputs, *, feedback=None, plan_failure=None):
        return asyncio.run(synthesis.synthesize(self.adapter, folder, inputs, feedback=feedback,
                                                plan_failure=plan_failure, max_repairs=self.max_repairs,
                                                client_factory=self.client_factory))

    def generate(self, profile_path: Path, *, file_hash: str | None = None, report_path: Path | None = None,
                 spec: EnvironmentSpecification | None = None, backend: str = "codex",
                 replay: Path | None = None, analysis_dir: Path | None = None) -> Path:
        require(sum(v is not None for v in (file_hash, report_path, spec, replay, analysis_dir)) == 1,
                "Supply one hash, report, specification, analysis directory or replay")
        profile = self.adapter.load_profile(profile_path)
        if replay is not None:
            require(self.adapter.supports_replay, "Platform does not support offline replay")
            check_approval(self.adapter, replay, for_replay=True)

        target = self.root / "Task2/output"
        target.mkdir(exist_ok=True, parents=True)
        folder = Path(tempfile.mkdtemp(prefix="lab-", dir=target))
        print(f"Run directory: {folder}", flush=True)
        if replay is not None or analysis_dir is not None:
            source = replay if replay is not None else analysis_dir
            facts = analysis.reuse(source, folder)
        else:
            facts = analysis.prepare(folder, file_hash=file_hash, report_path=report_path,
                                     spec=spec, backend=backend)
        sources = extend(read(folder, "sources.json"), self.adapter.source_metadata(profile))
        write_json(folder / "sources.json", sources)
        write_json(folder / "platform.json", identity(self.adapter))
        if replay is None:
            inputs = self.adapter.build_inputs(profile, facts)
            if analysis_dir is not None:
                write_json(folder / "reuse.json", {"source": str(analysis_dir.resolve()),
                                                  "spec_sha256": digest(folder / "task1-spec.json")})
            resolved = self._synthesize(folder, inputs)
        else:
            inputs = self.adapter.replay_inputs(profile, facts, read(replay, "inputs.json"))
            resolved = self._replay(replay, folder, inputs)

        trace(self.adapter, folder, resolved)
        self.stage_runtime(folder, resolved, offline=replay is not None)
        print(f"Terraform configuration: {folder / 'main.tf.json'}", flush=True)
        return folder

    def _replay(self, source, folder, inputs):
        require(same_json(inputs, read(source, "inputs.json")), "Saved inputs or platform constraints changed")
        approved = read(source, "approved.json")
        for name in GENERATED_FILES:
            shutil.copyfile(source / name, folder / name)
            require(digest(folder / name) == approved["artifacts"][name], "Changed replay artifact")
        design = read(folder, "requirements.json")
        self.adapter.check_design(design, inputs)
        resolved = self.adapter.validate_iac(read(folder, "main.tf.json"), design, inputs)
        require(same_json(approved["resources"], resolved), "Saved resource graph differs")
        write_json(folder / "replay.json", {"source": str(source.resolve()), "model_calls": 0})
        return resolved

    def stage_runtime(self, folder, resolved, *, offline):
        write_json(folder / "platform.json", identity(self.adapter))
        extra = self.adapter.stage(folder, resolved, self.root / ".tools", offline=offline)
        require(all(Path(name).name == name for name in extra), "Invalid staged artifact name")
        files = [*SOURCE_FILES, *GENERATED_FILES, "platform.json", *extra]
        files += [n for n in (*OPTIONAL_FILES, *RUN_MARKERS)
                  if (folder / n).is_file()]
        write_json(folder / "approved.json", {
            "review_version": 1,
            "resources": resolved, "artifacts": {key: digest(folder / key) for key in sorted(files)},
        })

    def revise(self, folder: Path, decision: dict) -> Path:
        """A rejected plan never overwrites the original evidence or state."""
        require(decision["action"] == "revise", "Operator stopped the run. See operations.json")
        require(not (folder / "revision.json").exists() and not (folder / "replay.json").exists(),
                "Automatic revision limit reached")
        return self._revision(folder, decision)

    def _revision(self, folder, decision, *, diagnostic=None):
        preflight(self.adapter, folder)
        new = Path(tempfile.mkdtemp(prefix="lab-rev-", dir=folder.parent))
        print(f"Revised run directory: {new}", flush=True)
        for name in (*SOURCE_FILES, *OPTIONAL_FILES, "reuse.json", "platform.json"):
            if (folder / name).is_file():
                shutil.copyfile(folder / name, new / name)
        write_json(new / "revision.json", {"previous_directory": str(folder), "reason": decision["reason"]})
        inputs = read(folder, "inputs.json")
        if diagnostic is None:
            feedback = {
                "previous": self.adapter.repair_document("requirements.json", read(folder, "requirements.json"), inputs),
                "change_requested": operations.design_change(decision["reason"]),
            }
            resolved = self._synthesize(new, inputs, feedback=feedback)
        else:
            resolved = self._synthesize(new, inputs, plan_failure=(folder, diagnostic))
        trace(self.adapter, new, resolved)
        self.stage_runtime(new, resolved, offline=diagnostic is not None)
        return new

    def terraform(self, folder: Path, *, apply: bool = False) -> dict:
        adapter = self.adapter
        resolved = preflight(adapter, folder)
        if apply:
            require(adapter.apply_stage and adapter.apply_stage not in ("plan", "failure"),
                    "Platform supports planning only")
            require(callable(adapter.verify_apply),
                    "Platform must implement deployment verification before apply")
            adapter.check_apply()
        runner = Terraform(self.root, folder, adapter)
        replay = (folder / "replay.json").exists()
        can_revise = not replay and not (folder / "revision.json").exists()
        context = adapter.review_evidence(read(folder, "inputs.json"), resolved)

        def failure(stage, exc, *, after_apply=False, diagnostic=None):
            if diagnostic is not None:
                attempts = read(folder, "generation.json")["attempts"]
                if replay or sum(row["file"] == "main.tf.json" for row in attempts) > self.max_repairs:
                    raise exc
            elif not can_revise or (after_apply and not adapter.retry_after_apply):
                raise exc
            evidence = {**context, **adapter.failure_evidence(folder),
                        "failure_stage": stage, "error_type": type(exc).__name__}
            if diagnostic is not None:
                evidence["diagnostic"] = diagnostic
            decision = self.operator(folder, "failure", evidence, can_revise=True)
            if decision["action"] != "revise":
                raise exc
            return self.terraform(self._revision(folder, decision, diagnostic=diagnostic), apply=apply)

        try:
            plan = runner.plan()
        except subprocess.CalledProcessError as exc:
            command = exc.cmd[1]
            if command not in ("init", "validate", "plan", "show"):
                raise
            diagnostic = (failure_diagnostic(command, exc.stdout, exc.stderr)
                          if command in ("validate", "plan") else None)
            return failure("terraform_" + command, exc, diagnostic=diagnostic)
        adapter.check_plan(plan, resolved)
        write_json(folder / "plan.json", plan["planned_values"])
        trace(adapter, folder, resolved, status="planned")
        plan_digest = digest(folder / "lab.plan")
        if not replay:
            decision = self.operator(folder, "plan", {**context, "plan_verified": True,
                                                       "apply_requested": apply}, can_revise=can_revise)
            if decision["action"] != "approve":
                return self.terraform(self.revise(folder, decision), apply=apply)
        if not apply:
            return self.result_manifest(folder, apply=False)

        require(same_json(preflight(adapter, folder), resolved) and digest(folder / "lab.plan") == plan_digest,
                "Configuration or plan changed during review")
        try:
            runner.apply()
        except subprocess.CalledProcessError as exc:
            return failure("terraform_apply", exc, after_apply=True)
        try:
            measurements = adapter.verify_apply(folder, read(folder, "requirements.json"))
        except (ValueError, subprocess.CalledProcessError) as exc:
            return failure(adapter.apply_stage + "_verification", exc, after_apply=True)
        if not replay:
            decision = self.operator(folder, adapter.apply_stage, {**context, **measurements})
            require(decision["action"] == "accept", "Operator requested review. See operations.json")
        trace(adapter, folder, resolved, status="completed")
        return self.result_manifest(folder, apply=True, measurements=measurements)

    def result_manifest(self, folder: Path, *, apply: bool, measurements=None) -> dict:
        result = extend({
            "status": "completed" if apply else "planned", "directory": str(folder),
            "platform": self.adapter.name, "platform_version": self.adapter.version,
            "sha256": read(folder, "task1-spec.json")["sample_hash"],
            "backend": read(folder, "analysis.json").get("backend"),
            "iac_backend": "replay" if (folder / "replay.json").exists() else "codex",
        }, self.adapter.result_details(folder, measurements=measurements))
        result["files"] = {f.name: str(f) for f in sorted(folder.iterdir())
                           if f.is_file() and f.name != "run.json"}
        seal_review(self.adapter, folder, result)
        write_json(folder / "run.json", result)
        return result
