"""Offline regressions for Task1 preference filtering and the grounded extension."""

from itertools import combinations, permutations, product

import pytest

from Task1.argumentation.grounded_extension import (
    GroundedExtensionConfig, GroundedExtensionSolver, IncrementalGroundedSolver,
)
from Task1.argumentation.models import Argument, ArgumentationFramework, ArgumentStatus, Attack
from Task1.argumentation.preference import PreferenceCalculator, PreferenceConfig


def framework(scores, edges):
    graph = ArgumentationFramework()
    for key, score in scores.items():
        graph.add_argument(Argument(key, key, key, 0.8, preference=score))
    for source, target in edges:
        graph.add_attack(Attack(source, target, "contradiction"))
    return graph


def test_isolated_tie_has_no_grounded_winner():
    calculator = PreferenceCalculator()
    solver = GroundedExtensionSolver(preference_calculator=calculator)
    graph = framework({"A": 0.86, "B": 0.86}, ["AB", "BA"])
    result = solver.compute(graph)
    assert result.undecided == {"A", "B"}
    assert result.accepted == result.rejected == set()
    assert all(a.status == ArgumentStatus.UNDECIDED for a in graph.arguments.values())
    assert calculator.get_stronger_argument(*graph.arguments.values()) is None
    assert result.get_attackers("A") == {"B"}
    assert result.get_attackers("B") == {"A"}
    assert solver.verify_grounded_extension(graph, set())
    assert not solver.verify_grounded_extension(graph, {"A"})


def test_equal_decimal_weighted_scores_preserve_both_directions():
    calculator = PreferenceCalculator()
    assert calculator.calculate_preference(0.6, 0.8) == calculator.calculate_preference(0.9, 0.1) == 0.66
    normalized = PreferenceConfig(alpha=0.1, beta=0.3)
    assert normalized == PreferenceConfig(0.25, 0.75) == PreferenceConfig(normalized.alpha, normalized.beta)
    with pytest.raises(ValueError, match="finite"):
        calculator.calculate_preference(float("nan"), 0.8)


def test_third_argument_defends_one_side_of_a_tie():
    solver = GroundedExtensionSolver(preference_calculator=PreferenceCalculator())
    graph = framework({"A": 0.6, "B": 0.6, "C": 0.9}, ["AB", "BA", "BC", "CB"])
    result = solver.compute(graph)
    assert result.accepted == {"A", "C"}
    assert result.rejected == {"B"}
    assert result.undecided == set()
    assert result.get_attackers("C") == set()
    assert graph.get_attackers("C") == {"B"}  # The original attack relation is preserved.
    assert solver.compute_characteristic_function(graph, set()) == {"C"}
    assert solver.verify_grounded_extension(graph, result.accepted)


def test_incremental_solver_refreshes_after_preference_and_defense_changes():
    solver = IncrementalGroundedSolver(GroundedExtensionSolver(preference_calculator=PreferenceCalculator()))
    graph = framework({"A": 0.6, "B": 0.6}, ["AB", "BA"])
    assert solver.compute(graph).undecided == {"A", "B"}
    graph.arguments["B"].preference = 0.7
    assert solver.compute(graph).accepted == {"B"}
    graph.add_argument(Argument("C", "C", "C", 0.9, preference=0.9))
    graph.add_attack(Attack("C", "B", "contradiction"))
    assert solver.compute(graph).accepted == {"A", "C"}


def test_iteration_budget_cannot_return_a_partial_extension():
    solver = GroundedExtensionSolver(GroundedExtensionConfig(max_iterations=1))
    with pytest.raises(RuntimeError, match="did not converge"):
        solver.compute(framework(dict.fromkeys("ABC", 1), ["AB", "BC"]))


def oracle(nodes, attacks):
    """Iterate F from the empty set, using only the relation on labeled nodes."""
    accepted = set()
    while True:
        defeated = {y for x, y in attacks if x in accepted}
        defended = set(nodes) - {y for x, y in attacks if x not in defeated}
        if accepted == defended:
            return accepted, defeated, set(nodes) - accepted - defeated
        accepted = defended


def test_four_node_grounded_extensions_against_independent_fixed_point():
    nodes = "ABCD"
    solver = GroundedExtensionSolver()
    directed = list(permutations(nodes, 2))
    for flags in product((False, True), repeat=len(directed)):
        attacks = {edge for edge, keep in zip(directed, flags) if keep}
        result = solver.compute(framework(dict.fromkeys(nodes, 1), attacks))
        assert (result.accepted, result.rejected, result.undecided) == oracle(nodes, attacks)

    solver = GroundedExtensionSolver(preference_calculator=PreferenceCalculator())
    pairs = list(combinations(nodes, 2))
    for flags in product((False, True), repeat=len(pairs)):
        conflicts = {edge for edge, keep in zip(pairs, flags) if keep}
        raw = conflicts | {(b, a) for a, b in conflicts}
        for values in product((0.3, 0.6, 0.9), repeat=len(nodes)):
            scores = dict(zip(nodes, values))
            attacks = {(a, b) for a, b in raw if scores[a] >= scores[b]}
            result = solver.compute(framework(scores, raw))
            assert (result.accepted, result.rejected, result.undecided) == oracle(nodes, attacks)
            assert result.effective_attacks == [
                {"attacker_id": a, "target_id": b} for a, b in sorted(attacks)
            ]
