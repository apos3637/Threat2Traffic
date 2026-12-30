"""Pairwise voting, data validation, and configuration on synthetic hypotheses."""

import asyncio
import json
import os
import re
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from Task1 import cli, config
from Task1.config import Config, DeliberationConfig, LLMConfig, VTConfig
from Task1.deliberation.conflict_detector import ConflictDetector
from Task1.evidence_graph.graph import EvidenceGraph
from Task1.evidence_graph.models import (
    ConstraintCategory,
    EdgeType,
    EvidenceEdge,
    EvidenceNode,
    SourceType,
)
from Task1.orchestrator import Stage1Orchestrator


def add(graph, key, text, confidence=0.8, source=SourceType.AGENT_STATIC):
    category = ConstraintCategory.OS_VERSION
    node = EvidenceNode.create_hypothesis(text, source, category, confidence)
    node.id = key
    graph.add_node(node)
    obs = EvidenceNode.create_observation(f"Observation for {key}", SourceType.AGENT_STATIC)
    graph.add_node(obs)
    graph.add_edge(EvidenceEdge.create(EdgeType.SUPPORTS, obs.id, key))


@pytest.fixture
def pair():
    graph = EvidenceGraph()
    add(graph, "A", "Windows only")
    add(graph, "B", "Linux only")
    return graph


def vote(a, b, **details):
    return {"hypothesis_a_id": a, "hypothesis_b_id": b, **details}


YES = {"conflicts": [vote("A", "B")]}
NO = {"conflicts": []}


def test_each_pair_gets_five_independent_samples_without_heuristic_overrides(pair):
    add(pair, "C", "Revised constraint", source=SourceType.DELIBERATION)
    duplicate = {"conflicts": [vote("A", "B"), vote("B", "A"), vote("A", "B")]}
    mixed = {"conflicts": [
        vote("C", "C"), vote("A", "B"), vote("missing", "C"),
        vote("C", "A", severity=0.4), vote("A", "C", severity=1),
    ]}
    replies = [duplicate, *([NO] * 4), *([mixed] * 4), NO, YES, *([NO] * 4)]
    model = AsyncMock()
    model.chat_json.side_effect = replies
    detector = ConflictDetector(model)
    conflict, = asyncio.run(detector.detect_conflicts(pair))
    assert (conflict.hypothesis_a_id, conflict.hypothesis_b_id) == ("A", "C")
    assert conflict.severity == pytest.approx(0.4)
    prompts = [call.args[0][1]["content"] for call in model.chat_json.call_args_list]
    assert [re.findall(r"^- \[(\w+)\]", p, re.M) for p in prompts] == [
        list(ids) for ids in ("AB", "AC", "BC") for _ in range(5)
    ]
    assert [(v["votes"], v["successful_samples"], v["confirmed"]) for v in detector.last_votes] == [
        (1, 5, False), (4, 5, True), (0, 4, False)
    ]
    assert all(v["required_votes"] == 4 and v["conflict_threshold"] == 0.7 for v in detector.last_votes)


@pytest.mark.parametrize("invalid", [
    TimeoutError(), {}, {"conflicts": "bad"}, {"conflicts": [vote("A", "A")]},
    {"conflicts": [vote("A", "not-a-hypothesis")]},
    {"conflicts": [vote("A", "B", severity=float("nan"))]},
])
def test_missing_decisive_vote_blocks_inconclusive_pair(pair, invalid):
    model = AsyncMock()
    model.chat_json.side_effect = [YES, YES, YES, NO, invalid]
    detector = ConflictDetector(model)
    with pytest.raises(ValueError, match="Inconclusive conflict vote"):
        asyncio.run(detector.detect_conflicts(pair))
    record, = detector.last_votes
    assert record["successful_samples"] == 4
    assert record["votes"] == 3
    assert record["confirmed"] is None


def test_repeated_rounds_do_not_duplicate_attacks_or_keep_a_cleared_conflict(pair):
    model = AsyncMock()
    model.chat_json.side_effect = [YES] * 4 + [TimeoutError()] + [YES] * 5 + [YES] * 3 + [NO] * 2
    detector = ConflictDetector(model)
    for expected in (1, 1, 0):
        conflicts = asyncio.run(detector.detect_conflicts(pair))
        detector.add_conflict_edges(pair, conflicts)
        assert len(conflicts) == expected
        assert len(pair.get_edges_by_type(EdgeType.DEBATE)) == 2 * expected
        assert all(h.attack_count == expected for h in pair.get_hypotheses())
    assert len(detector.last_votes) == 1


@pytest.mark.parametrize("samples, threshold", [(0, 0.7), (1.5, 0.7), (5, 0), (5, 1.1), (5, float("nan"))])
def test_invalid_sampling_configuration_fails_before_any_call(samples, threshold):
    with pytest.raises(ValueError):
        ConflictDetector(None, samples, threshold)
    with pytest.raises(ValueError):
        DeliberationConfig(ensemble_samples=samples, conflict_threshold=threshold)


@pytest.mark.parametrize("adversarial", [True, False])
@pytest.mark.parametrize("stronger", [True, False])
def test_both_coordinators_export_votes_and_only_effective_attackers(
    monkeypatch, tmp_path, adversarial, stronger
):
    settings = DeliberationConfig(
        ensemble_samples=4, conflict_threshold=0.75,
        use_adversarial_mode=adversarial, enable_cross_validation=False,
    )
    cfg = Config(VTConfig(""), LLMConfig(""), deliberation=settings, output_dir=tmp_path, log_dir=tmp_path)
    model = AsyncMock()
    model.chat_json.side_effect = [YES, YES, YES, NO, {"resolution": "neither"}]
    stage = Stage1Orchestrator(cfg, llm_client=model)

    async def synthesize(_parsed, graph, *_):
        add(graph, "A", "Linux Ubuntu only", confidence=0.9 if stronger else 0.8)
        add(graph, "B", "Linux Debian only")

    monkeypatch.setattr(stage, "_fetch_vt_report", AsyncMock(return_value={}))
    monkeypatch.setattr(stage, "_run_agent_analysis", synthesize)
    spec = asyncio.run(stage.analyze("a" * 64))
    path, = tmp_path.glob("*_deliberation.json")
    result = json.loads(path.read_text())
    record, = result["conflict_votes"]
    assert record == {
        "round": 1, "ensemble_samples": 4, "successful_samples": 4, "votes": 3,
        "conflict_threshold": 0.75, "required_votes": 3, "confirmed": True,
        "hypothesis_a_id": "A", "hypothesis_b_id": "B",
    }
    ext = result["grounded_extension"]
    assert ext["accepted"] == (["arg_A"] if stronger else [])
    assert ext["undecided"] == ([] if stronger else ["arg_A", "arg_B"])
    assert len(ext["effective_attacks"]) == (1 if stronger else 2)
    assert ext["preferences"]["arguments"]["arg_A"]["attackers"] == ([] if stronger else ["arg_B"])
    assert result["total_conflicts_detected"] == 1
    assert result["total_conflicts_resolved"] == spec.conflicts_resolved == int(stronger)
    assert spec.grounded_extension_size == int(stronger)


def test_three_agents_exclude_tied_os_constraints_from_training_spec(tmp_path):
    """Exercise the training path with fixed replies and no external services."""
    raw = {
        "file_report": {"data": {"id": "c" * 64, "attributes": {"magic": "ELF aarch64 GNU/Linux"}}},
        "behaviors": {"data": [{"attributes": {
            "sandbox_name": "Synthetic Linux", "ip_traffic": [{"transport_layer_protocol": "TCP"}]
        }}]},
    }
    profiles = {
        "StaticAnalysisAgent": ("os_version", "gnu_linux_header", "Linux Ubuntu only"),
        "ThreatIntelAgent": ("os_version", "linux_sandbox", "Linux Debian only"),
        "BehaviorAnalysisAgent": ("network_protocol", "transport_counts.tcp", "TCP"),
    }

    async def respond(messages):
        system, user = (m["content"] for m in messages)
        if "conflict detection" in system:
            ids = re.findall(r"\[(hyp_[0-9a-f]+)\].*?Linux (?:Ubuntu|Debian) only", user)
            return {"conflicts": [vote(*ids, severity=0.9)]} if len(ids) == 2 else NO
        if "challenging" in system:
            return {"severity": 0.1}
        if "cross-validating" in system:
            return {"validations": []}
        category, field, content = next(v for k, v in profiles.items() if k in system)
        if "generating" in system:
            return {"hypotheses": [{
                "category": category, "content": content, "confidence": 0.8,
                "supporting_observations": re.findall(r"obs_[0-9a-f]{8}", user),
            }]}
        return {"observations": [{
            "category": category, "evidence_type": field, "content": "TCP" if field.endswith("tcp") else "Linux"
        }]}

    cfg = Config(VTConfig(""), LLMConfig(""), output_dir=tmp_path, log_dir=tmp_path)
    model = AsyncMock()
    model.chat_json.side_effect = respond
    stage = Stage1Orchestrator(cfg, llm_client=model)
    spec = asyncio.run(stage.analyze("c" * 64, training_report=raw))
    result = json.loads((tmp_path / "deliberation.json").read_text())
    assert len(result["conflict_votes"]) == 3
    assert all(v["successful_samples"] == 5 for v in result["conflict_votes"])
    assert result["total_conflicts_detected"] == result["total_debates_conducted"] == 1
    assert len(result["grounded_extension"]["undecided"]) == 2
    assert result["total_conflicts_resolved"] == 0
    assert spec.grounded_extension_size == 1
    assert not spec.os_requirements.specific_versions
    assert [p.value for p in spec.network_constraints.protocols] == ["tcp"]


def test_orchestrator_validates_graph_before_export(monkeypatch, tmp_path):
    cfg = Config(VTConfig(""), LLMConfig(""), output_dir=tmp_path, log_dir=tmp_path)
    cfg.deliberation.enable_cross_validation = False
    stage = Stage1Orchestrator(cfg, llm_client=AsyncMock())

    async def unsupported(_parsed, graph, *_):
        graph.add_node(EvidenceNode.create_hypothesis(
            "Unverified", SourceType.AGENT_STATIC, ConstraintCategory.OS_VERSION
        ))

    monkeypatch.setattr(stage, "_fetch_vt_report", AsyncMock(return_value={}))
    monkeypatch.setattr(stage, "_run_agent_analysis", unsupported)
    with pytest.raises(ValueError, match="hypothesis_no_support"):
        asyncio.run(stage.analyze("b" * 64))
    assert not list(tmp_path.glob("*_spec.json"))


def test_cli_respects_environment_and_overrides_only_explicit_options(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "__file__", str(tmp_path / "config.py"))
    env = {
        "VT_API_KEY": "unused", "LLM_API_KEY": "unused", "ENSEMBLE_SAMPLES": "8",
        "CONFLICT_THRESHOLD": "0.6", "DELIBERATION_ROUNDS": "2", "AAF_ALPHA": "0.9",
        "AAF_BETA": "0.1", "USE_ADVERSARIAL_MODE": "false",
    }
    with patch.dict(os.environ, env, clear=True), patch.object(cli, "Stage1Orchestrator") as factory:
        factory.return_value.analyze = AsyncMock(return_value=SimpleNamespace(to_json=lambda: "{}"))
        for options, expected in [
            ([], (8, 0.6)), (["--ensemble-samples", "4", "--conflict-threshold", "1"], (4, 1.0)),
        ]:
            args = cli.create_parser().parse_args(["a" * 64, "--json-only", *options])
            assert asyncio.run(cli.run_analysis(args)) == 0
            cfg, = factory.call_args.args
            assert (cfg.aaf.alpha, cfg.aaf.beta) == (0.9, 0.1)
            assert not cfg.deliberation.use_adversarial_mode
            assert cfg.deliberation.max_rounds == 2
            assert (cfg.deliberation.ensemble_samples, cfg.deliberation.conflict_threshold) == expected
