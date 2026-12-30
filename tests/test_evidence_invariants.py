"""Formal graph properties and decision records for the two analysis entry points."""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from Task1.argumentation.models import ExtensionResult
from Task1.deliberation.coordinator import AdversarialCoordinator, DeliberationCoordinator
from Task1.deliberation.models import (ChallengeResult, ChallengeType, DebateSession, DebateVerdict,
                                       RebuttalResult, ValidationResult)
from Task1.evidence_graph.graph import EvidenceGraph
from Task1.evidence_graph.invariants import GraphInvariantChecker
from Task1.evidence_graph.models import (ConstraintCategory as Category, EdgeType, EvidenceEdge,
                                         EvidenceNode, HypothesisConflict, SourceType as Source)
from Task2.iac.provenance import check_graph
from Task2.qemu_lab.context import planning_evidence

STATIC, THREAT = Source.AGENT_STATIC, Source.AGENT_THREAT
OS = Category.OS_VERSION


def evidence_pair():
    graph = EvidenceGraph()
    for agent, field in [(STATIC, "gnu_linux_header"), (THREAT, "linux_sandbox")]:
        obs = EvidenceNode.create_observation("Linux", agent, OS, {"evidence_type": field, "raw_data": True})
        h = EvidenceNode.create_hypothesis("Linux", agent, OS, .8)
        graph.add_node(obs)
        graph.add_node(h)
        graph.add_edge(EvidenceEdge.create(EdgeType.SUPPORTS, obs.id, h.id))
    return graph, *sorted(graph.get_hypotheses(), key=lambda h: h.source.value)


def errors(graph, **kwargs):
    return [v.violation_type.value for v in GraphInvariantChecker(graph).check_all(**kwargs)]


def test_immutable_observations_survive_caller_mutations():
    g, a, b = evidence_pair()
    obs, = g.get_supporting_observations(a.id)
    with pytest.raises(ValueError):
        g.update_node(obs.id, content="changed")
    obs.content = "changed"
    g.get_node(obs.id).metadata["raw_data"] = False
    assert g.get_node(obs.id).content == "Linux"
    assert g.get_node(obs.id).metadata["raw_data"] is True
    with pytest.raises(ValueError):
        g.add_edge(EvidenceEdge.create(EdgeType.MODIFICATION, b.id, obs.id))


def test_reasoning_needs_distinct_inputs_and_exactly_one_modification():
    g, a, b = evidence_pair()
    r, _ = g.create_deliberation_link([a.id, a.id], "duplicate", "merge")
    assert "incomplete_reasoning" in errors(g)
    g.add_edge(EvidenceEdge.create(EdgeType.INPUT, b.id, r.id))
    assert "incomplete_reasoning" in errors(g)
    for i in range(2):
        h = EvidenceNode.create_hypothesis("Linux", STATIC, OS)
        g.add_node(h)
        g.create_modification_link(r.id, h.id)
    assert "incomplete_reasoning" in errors(g)


def test_cycle_is_not_a_grounded_revision():
    g, a, b = evidence_pair()
    c = EvidenceNode.create_hypothesis("Linux", STATIC, OS)
    g.add_node(c)
    r, _ = g.create_deliberation_link([a.id, c.id], "cycle", "merge")
    g.create_modification_link(r.id, c.id)
    assert "cycle_detected" in errors(g)


def test_validation_is_one_to_one_with_the_extension():
    g, a, b = evidence_pair()
    coordinator = AdversarialCoordinator(None)
    extension = ExtensionResult({"arg_" + a.id}, set(), set(), 1)
    assert errors(g, accepted={a.id})
    con, = coordinator.create_conclusions(g, extension)
    assert not errors(g, accepted={a.id})
    assert not g.get_reasoning_nodes()
    assert errors(g, accepted={b.id})
    g.add_edge(EvidenceEdge.create(EdgeType.VALIDATION, a.id, con.id))
    assert errors(g, accepted={a.id})


def test_two_observations_survive_revision_across_agents_and_json():
    g, a, b = evidence_pair()
    co = AdversarialCoordinator(None)
    session = DebateSession("c", a.id, b.id, a.source, b.source)
    challenge = ChallengeResult(b.source, a.id, ChallengeType.EVIDENCE_GAP, "Clarify OS")
    rebuttal = RebuttalResult(a.source, a.id, "Clarified", accepts_modification=True,
                              proposed_refinement="Linux required")
    defender = SimpleNamespace(rebut_challenge=AsyncMock(return_value=rebuttal), agent_name="A")
    challenger = SimpleNamespace(challenge_hypothesis=AsyncMock(return_value=challenge), agent_name="B")
    asyncio.run(co._run_single_debate(session, g, defender, challenger))
    asyncio.run(co._apply_debate_outcome(session, g))
    revised = session.outcome.merged_hypothesis
    r, = g.get_reasoning_nodes()
    assert {h.id for h in g.get_input_hypotheses_for_reasoning(r.id)} == {a.id,b.id}
    assert g.get_modified_hypotheses_from_reasoning(r.id) == [revised]
    assert not errors(g)
    result = asyncio.run(AdversarialCoordinator(NoConflict(), max_rounds=1).deliberate(g))
    co.create_conclusions(g, result.final_extension)
    sources = {"agent_inputs": {STATIC.value: {"gnu_linux_header": True}, THREAT.value: {"linux_sandbox": True}}}
    paths = check_graph(g.to_dict(), result.to_dict(), sources)
    path, = [p for p in paths.values() if p["hypothesis"] == revised.id]
    assert set(path["fields"]) == {"gnu_linux_header", "linux_sandbox"}
    assert len(planning_evidence({"backend": "codex"}, paths)["conclusions"]) == 3
    assert not errors(EvidenceGraph.from_dict(g.to_dict()))
    g.get_conclusions()[0].content = "Unrelated"
    with pytest.raises(ValueError):
        check_graph(g.to_dict(), result.to_dict(), sources)


class NoConflict:
    async def chat_json(self, messages):
        return {"conflicts": []}


def test_basic_merge_has_complete_reasoning():
    g, a, b = evidence_pair()
    co = DeliberationCoordinator(None)
    co._resolve_single_conflict = AsyncMock(return_value={
        "resolution":"merge", "merged_hypothesis":{"content":"Linux required"}})
    conflict = HypothesisConflict(a.id,b.id,"contradiction","merge")
    asyncio.run(co._resolve_conflicts(g,[conflict],1))
    assert len(g.get_reasoning_nodes()) == 1
    assert not errors(g)


def test_cross_validation_only_counts_once_with_owned_observations():
    g, a, b = evidence_pair()
    owned, = g.get_supporting_observations(a.id)
    foreign, = g.get_supporting_observations(b.id)
    def vote(obs):
        return ValidationResult(a.source,b.id,DebateVerdict.SUPPORT,"vote",.3,[obs])
    agent = SimpleNamespace(agent_name="A", cross_validate=AsyncMock(return_value=[
        vote("obs_missing"),vote(foreign.id),vote(owned.id),vote(owned.id)]))
    co = AdversarialCoordinator(None, agents={a.source:agent})
    result = asyncio.run(co._run_cross_validation(g,1))
    assert len(result.validations) == 1
    assert b.confidence == pytest.approx(.86)
    assert not g.get_reasoning_nodes()


def test_cross_validation_preserves_a_decimal_tie_in_the_grounded_extension():
    graph, a, b = evidence_pair()
    graph.update_node(b.id, confidence=0.82)
    owned, = graph.get_supporting_observations(b.id)
    vote = ValidationResult(b.source, a.id, DebateVerdict.SUPPORT, "vote", 0.1, [owned.id])
    agent = SimpleNamespace(cross_validate=AsyncMock(return_value=[vote]))
    model = AsyncMock()
    model.chat_json.return_value = {"conflicts": [
        {"hypothesis_a_id": a.id, "hypothesis_b_id": b.id, "severity": 0.5},
    ]}
    coordinator = AdversarialCoordinator(model, agents={b.source: agent}, max_rounds=1)
    result = asyncio.run(coordinator.deliberate(graph))

    # 0.8 + 0.1 * 0.2 equals 0.82. Both attacks must survive preference filtering.
    assert a.confidence == b.confidence == 0.82
    assert result.final_extension.undecided == {"arg_" + a.id, "arg_" + b.id}
    assert not result.final_extension.accepted
    assert result.total_conflicts_resolved == 0


def test_fractional_support_tie_survives_graph_build_update_and_replay():
    graph = EvidenceGraph()
    a, b, c = [EvidenceNode.create_hypothesis(name, STATIC, OS, confidence)
               for name, confidence in (("A", 0.75), ("B", 0.50), ("C", 0.90))]
    for hyp in (a, b, c):
        graph.add_node(hyp)
    for index in range(12):
        obs = EvidenceNode.create_observation(f"Observation {index}", STATIC, OS)
        graph.add_node(obs)
        for hyp, count in ((a, 1), (b, 8), (c, 12)):
            if index < count:
                graph.add_edge(EvidenceEdge.create(EdgeType.SUPPORTS, obs.id, hyp.id))
    for source, target in ((a, b), (b, a)):
        graph.add_edge(EvidenceEdge.create(EdgeType.DEBATE, source.id, target.id))

    coordinator = DeliberationCoordinator(None)
    framework = coordinator._build_aaf(graph)
    first, second = [framework.arguments["arg_" + h.id] for h in (a, b)]
    # 0.7 * 0.75 + 0.3 * 1/12 = 0.7 * 0.50 + 0.3 * 8/12.
    assert first.preference == second.preference == 0.55
    for arg in (first, second):
        arg.preference = arg.support_degree = 0.0
    coordinator.preference_calculator.update_preferences(framework, graph)
    assert first.preference == second.preference == 0.55
    assert (first.support_degree, second.support_degree) == (1 / 12, 8 / 12)
    result = coordinator.extension_solver.compute(framework)
    assert result.undecided == {first.id, second.id}
    replay = coordinator.recompute_decision(
        EvidenceGraph.from_dict(graph.to_dict()), coordinator._preferences(framework, result)
    )
    assert replay["undecided"] == sorted(result.undecided)
    assert replay["effective_attacks"] == result.effective_attacks


def test_last_round_revision_is_voted_on_and_original_claim_preserved():
    graph, a, b = evidence_pair()
    model = AsyncMock()
    conflict = {"hypothesis_a_id": a.id, "hypothesis_b_id": b.id, "severity": .9}
    model.chat_json.side_effect = [
        {"conflicts": [conflict]},
        {"resolution": "neither", "reasoning": "Clarify the Linux requirement",
         "modifications": [{"target_hypothesis_id": a.id, "new_content": "Linux required"}]},
        {"conflicts": []}, {"conflicts": []},
    ]
    coordinator = DeliberationCoordinator(model, max_rounds=1, ensemble_samples=1)
    result = asyncio.run(coordinator.deliberate(graph))
    revised, = [h for h in graph.get_hypotheses() if "refined_from" in h.metadata]
    assert graph.get_node(a.id).content == "Linux"
    assert len(result.conflict_votes) == 3
    assert result.final_extension.accepted == {"arg_" + revised.id}
    assert result.final_extension.undecided == {"arg_" + h.id for h in (a, b)}
    coordinator.create_conclusions(graph, result.final_extension)
    assert not errors(graph, accepted={revised.id})


def test_snapshot_recomputes_the_stored_decision_and_checks_its_scores():
    graph, a, b = evidence_pair()
    co = AdversarialCoordinator(NoConflict(), max_rounds=1)
    result = asyncio.run(co.deliberate(graph))
    co.create_conclusions(graph, result.final_extension)
    sources = {"agent_inputs": {STATIC.value: {"gnu_linux_header": True}, THREAT.value: {"linux_sandbox": True}}}
    review = result.to_dict()
    review["grounded_extension"]["preferences"]["arguments"]["arg_" + b.id]["preference"] = 0
    with pytest.raises(ValueError, match="differs from evidence graph"):
        check_graph(graph.to_dict(), review, sources)
