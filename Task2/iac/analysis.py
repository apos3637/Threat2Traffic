"""Prepare a portable analysis before applying any platform capability checks."""

import asyncio
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import tempfile

from dotenv import dotenv_values

from Task1.config import Config, LLMConfig, VTConfig
from Task1.orchestrator import Stage1Orchestrator
from Task1.spec_extractor.models import EnvironmentSpecification
from Task1.utils.codex_client import CodexClient, parse_object
from Task1.vt_client.summary import fetch_report, summarize
from .artifacts import ROOT, SOURCE_FILES, OPTIONAL_FILES, digest, read, require, write_json
from .provenance import accepted_paths, snapshot
from .spec import load_spec_from_file


@dataclass(frozen=True)
class Analysis:
    spec: EnvironmentSpecification
    summary: dict
    conclusions: dict

    @property
    def file_writes(self) -> bool:
        if not self.summary.get("event_counts", {}).get("files_written"):
            return False
        return self.summary.get("backend") == "report" or any(
            path["category"] == "file_system" and "event_counts.files_written" in path["fields"]
            for path in self.conclusions.values()
        )


async def analyze(raw, observed, folder, backend):
    if backend == "codex":
        client = CodexClient()
        llm = LLMConfig(api_key="", model="codex", base_url="")
    elif backend == "openai":
        env = dotenv_values(ROOT / "Task1/.env")
        key = os.environ.get("OPENAI_API_KEY") or env.get("OPENAI_API_KEY")
        if not key:
            raise ValueError("Set OPENAI_API_KEY for --backend openai")
        model = os.environ.get("OPENAI_MODEL") or env.get("OPENAI_MODEL") or "gpt-4.1-mini"
        llm = LLMConfig(api_key=key, base_url="https://api.openai.com/v1", model=model)
        client = None
    else:
        raise ValueError(f"Unknown agent backend: {backend}")
    config = Config(vt=VTConfig(api_key=""), llm=llm, output_dir=folder, log_dir=folder)
    pipeline = Stage1Orchestrator(config, llm_client=client)
    try:
        spec = await pipeline.analyze(observed.sample_hash, training_report=raw)
    finally:
        if client is not None:
            write_json(folder / "analysis-calls.json", {"backend": "codex", "calls": client.receipts})
    require(spec.os_requirements.family == observed.os_requirements.family,
            "Task1 did not confirm the reported OS")
    require(spec.os_requirements.architecture == observed.os_requirements.architecture,
            "Task1 architecture disagrees with the report")
    confirmed = set(spec.network_constraints.protocols) & set(observed.network_constraints.protocols)
    require(set(spec.network_constraints.required_protocols or ()) <= confirmed,
            "Task1 requires a protocol without positive report evidence")
    spec.network_constraints.protocols = sorted(confirmed, key=lambda p: p.value)
    graph = read(folder, "graph.json")
    sources = {n["source"] for n in graph["nodes"] if n["type"] == "observation"}
    require({"agent_static", "agent_behavior", "agent_threat"} <= sources,
            "Incomplete three-agent analysis")
    return spec


def prepare(folder: Path, *, file_hash: str | None = None, report_path: Path | None = None,
            spec: EnvironmentSpecification | None = None, backend: str = "codex") -> Analysis:
    """Run the report-only analysis or import a bare spec. Store no host profile here."""
    require(sum(v is not None for v in (file_hash, report_path, spec)) == 1,
            "Supply one hash, report or specification")
    raw = None
    if spec is None:
        raw = (parse_object(report_path.read_text(encoding="utf-8"))
               if report_path is not None else asyncio.run(fetch_report(file_hash)))
        summary, spec = summarize(raw)
        summary["source"] = "local VT report" if report_path is not None else "VirusTotal API v3"
        summary["backend"] = backend
    else:
        summary = {"source": "Task1 spec", "sha256": spec.sample_hash, "backend": None}
    require(re.fullmatch(r"[a-fA-F0-9]{64}", spec.sample_hash), "A valid SHA-256 is required")
    write_json(folder / "analysis.json", summary)
    write_json(folder / "sources.json", snapshot(raw, summary, spec))
    if raw is not None and backend != "report":
        spec = asyncio.run(analyze(raw, spec, folder, backend))
    require(spec.sample_hash == summary["sha256"], "Mismatched analysis hash")
    spec.save(str(folder / "task1-spec.json"))
    return Analysis(spec, summary, accepted_paths(folder))


def export(*, file_hash=None, report_path=None, backend="codex", root=ROOT) -> dict:
    """Produce an analysis-only bundle with no dependency on a platform or Terraform."""
    target = root / "Task2/output"
    target.mkdir(exist_ok=True, parents=True)
    folder = Path(tempfile.mkdtemp(prefix="analysis-", dir=target))
    facts = prepare(folder, file_hash=file_hash, report_path=report_path, backend=backend)
    files = [*SOURCE_FILES, *(name for name in OPTIONAL_FILES if (folder / name).is_file())]
    manifest = {"version": 1, "artifacts": {name: digest(folder / name) for name in files}}
    write_json(folder / "analysis-manifest.json", manifest)
    return {"directory": str(folder), "status": "analyzed", "backend": backend,
            "sha256": facts.spec.sample_hash, "conclusions": len(facts.conclusions),
            "files": {name: str(folder / name) for name in [*files, "analysis-manifest.json"]}}


def reuse(source: Path, folder: Path) -> Analysis:
    """Copy only Task1 evidence, without loading the prior adapter or runtime."""
    if (source / "approved.json").exists():
        manifest = read(source, "approved.json")
    else:
        manifest = read(source, "analysis-manifest.json")
        require(type(manifest["version"]) is int and manifest["version"] == 1, "Unsupported analysis version")
    recorded = manifest["artifacts"]
    for name in (*SOURCE_FILES, *OPTIONAL_FILES):
        if name in OPTIONAL_FILES and name not in recorded:
            continue
        require(name in recorded and not (source / name).is_symlink(), f"Missing source artifact: {name}")
        shutil.copyfile(source / name, folder / name)
        require(digest(folder / name) == recorded[name], f"Changed analysis artifact: {name}")
    spec = load_spec_from_file(folder / "task1-spec.json")
    summary = read(folder, "analysis.json")
    sources = read(folder, "sources.json")
    require(re.fullmatch(r"[a-fA-F0-9]{64}", spec.sample_hash)
            and sources["sha256"] == summary["sha256"] == spec.sample_hash,
            "Mismatched analysis hash")
    if summary.get("backend") == "codex":
        require("analysis-calls.json" in recorded, "Missing analysis receipts")
    # Copy only the portable source ledger. A prior adapter may have added profile metadata.
    keys = ("source", "sha256", "recorded_utc", "reports", "behavior_reports", "field_sources", "agent_inputs")
    write_json(folder / "sources.json", {key: sources[key] for key in keys if key in sources})
    return Analysis(spec, summary, accepted_paths(folder))
