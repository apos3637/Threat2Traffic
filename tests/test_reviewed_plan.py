"""Run the offline analysis, correction and replay flow using real Terraform plan only."""
from copy import deepcopy
import os
import re
from unittest.mock import AsyncMock

import pytest

from Task2.iac import analysis
from Task2.iac.artifacts import ROOT, read
from Task2.iac.pipeline import Pipeline
from Task2.iac.terraform import Terraform
from Task2.platforms.qemu import Adapter
from Task2.validators.syntax_validator import TerraformValidator
from test_qemu_contract import FakeCodexClient, adaptive_tcp_fixture


@pytest.mark.skipif(not TerraformValidator.is_available(), reason="Terraform required")
def test_hash_to_corrected_approved_plan_and_offline_replay(monkeypatch, tmp_path):
    """Only the VT and model boundaries are stubbed. Never call apply."""
    digest = "a" * 64
    fetch = AsyncMock(return_value={
        "file_report": {"data": {"id": digest, "attributes": {"magic": "ELF aarch64 GNU/Linux"}}},
        "behaviors": {"data": [{"attributes": {"sandbox_name": "Linux fixture",
                      "ip_traffic": [{"transport_layer_protocol": "tcp"}]}}]},
    })
    monkeypatch.setattr(analysis, "fetch_report", fetch)
    roles = {
        "StaticAnalysisAgent": [("os_version", "gnu_linux_header", "Linux"),
                                ("os_architecture", "architecture", "arm64")],
        "ThreatIntelAgent": [("os_version", "linux_sandbox", "Linux")],
        "BehaviorAnalysisAgent": [("network_protocol", "transport_counts.tcp", "TCP")],
    }

    async def respond(messages):
        system, prompt = (m["content"] for m in messages)
        if "conflict detection" in system:
            return {"conflicts": []}
        if "cross-validating" in system:
            return {"validations": [{"hypothesis_id": key, "verdict": "neutral"}
                                    for key in set(re.findall(r"hyp_[0-9a-f]{8}", prompt))]}
        rows = next(values for name, values in roles.items() if name in system)
        if "generating" in system:
            ids = re.findall(r"obs_[0-9a-f]{8}", prompt)
            return {"hypotheses": [{"category": category, "content": text, "confidence": .9,
                                     "supporting_observations": [key], "required": True}
                                    for (category, _, text), key in zip(rows, ids, strict=True)]}
        return {"observations": [{"category": category, "evidence_type": field, "content": text}
                                 for category, field, text in rows]}

    model = AsyncMock()
    model.chat_json.side_effect = respond
    model.receipts = []
    monkeypatch.setattr(analysis, "CodexClient", lambda: model)
    monkeypatch.setenv("PATH", str(ROOT / ".tools") + os.pathsep + os.environ["PATH"])
    monkeypatch.setattr(Terraform, "apply", lambda *_: pytest.fail("unexpected apply"))
    design, doc = adaptive_tcp_fixture(dict(protocols=["tcp"], required_ports=[],
                                            required_software=[], write_evidence=False))
    bad = deepcopy(doc)
    wrong = "${terraform_data.missing.input.slot}"
    bad["resource"]["terraform_data"]["echo"]["input"]["link"] = wrong
    client = FakeCodexClient(design, bad, doc, {"action": "approve", "reason": "计划符合证据"})
    pipe = Pipeline(Adapter(), root=tmp_path, client_factory=lambda: client)
    profile = ROOT / "Task2/profiles/qemu.yaml"
    folder = pipe.generate(profile, file_hash=digest)
    assert pipe.terraform(folder)["status"] == "planned"
    fetch.assert_awaited_once_with(digest)
    review = read(folder, "deliberation.json")
    assert len(review["conflict_votes"]) == 6
    assert sum(v["successful_samples"] for v in review["conflict_votes"]) == 30
    assert len(review["cross_validations"][0]["validations"]) == 8
    assert not review["debates"]
    assert read(folder, "graph.json")["statistics"]["nodes_by_type"]["reasoning"] == 0
    spec = read(folder, "task1-spec.json")
    assert spec["network_constraints"]["required_protocols"] == ["tcp"]
    assert {c["conclusion_id"] for c in spec["constraint_coverage"]} == set(read(folder, "trace.json")["conclusions"])
    draft, rejected, corrected = read(folder, "generation.json")["attempts"]
    assert draft["accepted"] and not rejected["accepted"] and corrected["accepted"]
    assert rejected["diagnostic"]["location"] == "$.resource.terraform_data.echo.input.link"
    assert wrong in client.prompts[2] and "repair_feedback" in client.prompts[2]
    assert read(folder, "main.tf.json") == doc
    offline = Pipeline(Adapter(), root=tmp_path, client_factory=lambda: pytest.fail("unexpected inference"))
    replay = offline.generate(profile, replay=folder)
    assert offline.terraform(replay)["status"] == "planned"
    assert read(replay, "plan.json") == read(folder, "plan.json")
    assert fetch.await_count == 1
