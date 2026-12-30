"""Preference function for hypothesis ranking in AAF.

Implements: π(h) = α·Conf(h) + β·Support(h)
where α = 0.7, β = 0.3 (default)
"""

from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from math import isfinite
from typing import List, Optional

from .models import Argument, ArgumentationFramework
from ..evidence_graph.graph import EvidenceGraph
from ..evidence_graph.models import EvidenceNode


@dataclass
class PreferenceConfig:
    """Configuration for preference calculation."""
    alpha: float = 0.7  # Weight for confidence
    beta: float = 0.3   # Weight for support degree

    def __post_init__(self):
        # Normalize weights
        total = self.alpha + self.beta
        if self.alpha < 0 or self.beta < 0 or not isfinite(total) or total == 0:
            raise ValueError("Preference weights must be finite, nonnegative and have a positive sum")
        if total != 1.0:
            # Normalizing a saved pair a second time must not change its scores.
            alpha, beta = Decimal(str(self.alpha)), Decimal(str(self.beta))
            self.alpha = float(alpha / (alpha + beta))
            self.beta = float(beta / (alpha + beta))


class PreferenceCalculator:
    """Calculate preference scores for hypotheses/arguments.

    The preference function π(h) = α·Conf(h) + β·Support(h) determines
    which arguments should be preferred in case of conflicts.
    """

    def __init__(self, config: Optional[PreferenceConfig] = None):
        self.config = config or PreferenceConfig()

    def calculate_preference(
        self,
        confidence: float,
        support_degree: float | Fraction,
    ) -> float:
        """Calculate preference score.

        Args:
            confidence: Conf(h) - confidence score of the hypothesis
            support_degree: Support(h) - normalized support from evidence

        Returns:
            π(h) = α·Conf(h) + β·Support(h)
        """
        if not isfinite(confidence) or not isfinite(support_degree):
            raise ValueError("Preference inputs must be finite")
        # Use the original observation ratio for graph scores. Rounding 8/12
        # to a decimal float before weighting can break an exact tie.
        support = support_degree if isinstance(support_degree, Fraction) else Fraction(str(support_degree))
        return float(
            Fraction(str(self.config.alpha)) * Fraction(str(confidence))
            + Fraction(str(self.config.beta)) * support
        )

    @staticmethod
    def _support_degrees(graph: EvidenceGraph) -> dict[str, Fraction]:
        counts = {hyp.id: len(graph.get_supporting_observations(hyp.id))
                  for hyp in graph.get_hypotheses()}
        maximum = max(counts.values(), default=0) or 1
        return {key: Fraction(count, maximum) for key, count in counts.items()}

    def calculate_support_degree(
        self,
        hypothesis: EvidenceNode,
        graph: EvidenceGraph,
    ) -> float:
        """Calculate Support(h) - normalized support from observations.

        Support(h) = number of supporting observations / max observations for any hypothesis
        """
        return float(self._support_degrees(graph).get(hypothesis.id, 0))

    def calculate_argument_preference(
        self,
        argument: Argument,
    ) -> float:
        """Calculate preference for an argument."""
        return self.calculate_preference(
            argument.confidence,
            argument.support_degree,
        )

    def update_preferences(
        self,
        framework: ArgumentationFramework,
        graph: Optional[EvidenceGraph] = None,
    ) -> None:
        """Update preference scores for all arguments in the framework.

        If graph is provided, recalculates support degrees from evidence.
        """
        degrees = self._support_degrees(graph) if graph is not None else {}
        for arg in framework.arguments.values():
            support = degrees.get(arg.hypothesis_id, arg.support_degree)
            arg.preference = self.calculate_preference(arg.confidence, support)
            arg.support_degree = float(support)

    def compare_arguments(self, arg1: Argument, arg2: Argument) -> int:
        """Compare two arguments by preference.

        Returns:
            1 if arg1 > arg2 (arg1 preferred)
            -1 if arg1 < arg2 (arg2 preferred)
            0 if equal
        """
        if not isfinite(arg1.preference) or not isfinite(arg2.preference):
            raise ValueError("Argument preferences must be finite")
        if arg1.preference > arg2.preference:
            return 1
        elif arg1.preference < arg2.preference:
            return -1
        return 0

    def get_stronger_argument(
        self,
        arg1: Argument,
        arg2: Argument,
    ) -> Optional[Argument]:
        """Return the strictly preferred argument, or None for a tie."""
        order = self.compare_arguments(arg1, arg2)
        if order == 0:
            return None
        return arg1 if order > 0 else arg2

    def rank_arguments(
        self,
        arguments: List[Argument],
        descending: bool = True,
    ) -> List[Argument]:
        """Rank arguments by preference score.

        Args:
            arguments: List of arguments to rank
            descending: If True, highest preference first

        Returns:
            Sorted list of arguments
        """
        return sorted(
            arguments,
            key=lambda a: a.preference,
            reverse=descending,
        )


class PreferenceBasedAttackResolver:
    """Resolve attacks based on preference scores.

    Only a strictly stronger target defeats an attack. A tied conflict
    therefore keeps both directions until the grounded extension is computed.
    """

    def __init__(self, calculator: PreferenceCalculator):
        self.calculator = calculator

    def is_successful_attack(
        self,
        attacker: Argument,
        target: Argument,
    ) -> bool:
        """Check if an attack is successful based on preference.

        Attack from attacker to target succeeds if π(attacker) >= π(target).
        """
        return self.calculator.compare_arguments(attacker, target) >= 0

    def filter_successful_attacks(
        self,
        framework: ArgumentationFramework,
    ) -> ArgumentationFramework:
        """Create a new framework with only successful attacks.

        This implements preference-based defeat: weaker arguments cannot
        successfully attack stronger ones.
        """
        filtered = ArgumentationFramework()

        # Copy all arguments
        for arg in framework.arguments.values():
            filtered.add_argument(arg)

        # Preserve the original directions of tied attacks.
        for attack in framework.attacks:
            attacker = framework.arguments.get(attack.attacker_id)
            target = framework.arguments.get(attack.target_id)

            if attacker and target:
                if self.is_successful_attack(attacker, target):
                    filtered.add_attack(attack)

        return filtered
