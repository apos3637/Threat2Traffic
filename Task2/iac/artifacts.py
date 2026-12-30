"""Shared run artifacts and integrity checks for Terraform JSON bundles."""

import hashlib
import json
from pathlib import Path

from Task1.utils.codex_client import parse_object
from .adapter import PlatformAdapter

ROOT = Path(__file__).resolve().parents[2]
SOURCE_FILES = ("analysis.json", "sources.json", "task1-spec.json")
OPTIONAL_FILES = ("graph.json", "deliberation.json", "analysis-calls.json")
RUN_MARKERS = ("reuse.json", "revision.json", "replay.json")
GENERATED_FILES = ("inputs.json", "requirements.json", "spec.json", "generation.json",
                   "main.tf.json", "terraform.tfvars.json")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(folder: Path, filename: str) -> dict:
    return parse_object((folder / filename).read_text(encoding="utf-8"))


def write_json(path: Path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def same_json(left, right) -> bool:
    # Python's == treats True and 1 as equal.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def identity(adapter: PlatformAdapter) -> dict:
    return {"name": adapter.name, "version": adapter.version}


def check_platform(adapter: PlatformAdapter, folder: Path) -> None:
    if not (folder / "platform.json").exists():
        require(adapter.accepts_legacy(folder), "Missing platform identity")
    else:
        require(same_json(read(folder, "platform.json"), identity(adapter)),
                "Platform or adapter version mismatch")


def _review_files(adapter: PlatformAdapter, folder: Path, result: dict) -> dict:
    """Tie approval to the checked resources and the plan in this run."""
    status = result.get("status")
    require(status in ("planned", "completed") and result.get("platform") == adapter.name,
            "Replay requires a successful reviewed run on this platform")
    files = ["approved.json", "plan.json"]
    if (folder / "replay.json").exists():
        require(result.get("iac_backend") == "replay" and "replay.json" in read(folder, "approved.json")["artifacts"],
                "Unverified replay source")
    else:
        files.append("operations.json")
        require((folder / "operations.json").is_file(), "Replay requires an approved plan")
        decisions = read(folder, "operations.json").get("decisions", [])
        expected = [("plan", "approve")]
        if status == "completed":
            expected.append((adapter.apply_stage, "accept"))
        require([(d["stage"], d["action"]) for d in decisions] == expected,
                "Replay requires approval without subsequent rejection")
    require(all((folder / name).is_file() and not (folder / name).is_symlink() for name in files),
            "Missing review artifact")
    return {name: digest(folder / name) for name in files}


def seal_review(adapter: PlatformAdapter, folder: Path, result: dict) -> None:
    """Only successful runs with persisted decisions are eligible for replay."""
    if adapter.supports_replay and any((folder / f).is_file() for f in ("operations.json", "replay.json")):
        result["review_artifacts"] = _review_files(adapter, folder, result)


def check_approval(adapter: PlatformAdapter, folder: Path, *, for_replay=False) -> dict:
    check_platform(adapter, folder)
    approved = read(folder, "approved.json")
    names = approved["artifacts"]
    required = {*SOURCE_FILES, *GENERATED_FILES}
    if (folder / "platform.json").exists():
        required.add("platform.json")
    required.update(name for name in OPTIONAL_FILES if (folder / name).exists())
    if "platform.json" in required:
        required.update(name for name in RUN_MARKERS if (folder / name).exists())
    require(required <= names.keys(), "Approval is missing required artifacts")
    for name, expected in names.items():
        path = folder / name
        require(Path(name).name == name and not path.is_symlink() and digest(path) == expected,
                f"Changed file after validation: {name}")
    if for_replay:
        manifest = folder / "run.json"
        require(manifest.is_file() and not manifest.is_symlink(), "Replay requires a successful reviewed run")
        result = read(folder, "run.json")
        review = _review_files(adapter, folder, result)
        if "review_version" in approved:
            require(approved["review_version"] == 1 and result.get("review_artifacts") == review,
                    "Replay review artifacts differ from the approved run")
        else:
            # Historical plans can supply a direct approval, but old replay copies
            # without a recorded decision must use their original reviewed run.
            require("operations.json" in review, "Use the original approved plan for this legacy replay")
    return approved


def preflight(adapter: PlatformAdapter, folder: Path) -> dict:
    require(not (folder / ".terraformrc").exists(), "Unexpected Terraform CLI configuration")
    tf_files = {f.name for f in folder.iterdir() if f.name.endswith((".tf", ".tf.json", ".tfvars", ".tfvars.json"))}
    require(tf_files == {"main.tf.json", "terraform.tfvars.json"}, "Unexpected additional Terraform files")
    approval = check_approval(adapter, folder)
    inputs, design = read(folder, "inputs.json"), read(folder, "requirements.json")
    adapter.check_design(design, inputs)
    resolved = adapter.validate_iac(read(folder, "main.tf.json"), design, inputs)
    require(same_json(adapter.parameters(design, inputs), read(folder, "terraform.tfvars.json")),
            "Parameter values differ from approved design")
    require(same_json(resolved, approval["resources"]), "Approved resources have changed")
    adapter.check_runtime(folder, resolved)
    results = read(folder, "generation.json")["attempts"]
    for filename in ("main.tf.json", "requirements.json"):
        accepted = [a for a in results if a["file"] == filename and a.get("accepted")]
        require(len(accepted) == 1 and accepted[0]["response_sha256"] == digest(folder / filename),
                "File differs from accepted Codex response")
    return resolved
