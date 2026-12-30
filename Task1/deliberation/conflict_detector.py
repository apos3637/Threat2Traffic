"""Pairwise conflict detection by independent model votes."""

from collections import Counter
from decimal import Decimal
from itertools import combinations
from math import ceil, fsum
from typing import Any

from ..agents.prompts import CONFLICT_DETECTION_PROMPT
from ..config import DeliberationConfig, validate_conflict_sampling
from ..evidence_graph.graph import EvidenceGraph
from ..evidence_graph.models import EdgeType, EvidenceEdge, EvidenceNode, HypothesisConflict
from ..utils.llm_client import LLMClient
from ..utils.logger import get_logger

logger = get_logger("conflict_detector")


class ConflictDetector:
    """Vote on each unordered pair, counting at most one vote per reply."""

    def __init__(
        self,
        llm_client: LLMClient,
        ensemble_samples: int = DeliberationConfig.ensemble_samples,
        conflict_threshold: float = DeliberationConfig.conflict_threshold,
    ):
        validate_conflict_sampling(ensemble_samples, conflict_threshold)
        self.llm_client = llm_client
        self.ensemble_samples = ensemble_samples
        self.conflict_threshold = conflict_threshold
        self.last_votes: list[dict[str, Any]] = []

    async def detect_conflicts(
        self, graph: EvidenceGraph, *, involving: set[str] | None = None,
    ) -> list[HypothesisConflict]:
        """Sample all pairs, or just the pairs introduced during a revision."""
        self.last_votes = []
        conflicts = []
        hypotheses = sorted(graph.get_hypotheses(), key=lambda h: h.id)
        for first, second in combinations(hypotheses, 2):
            if involving is not None and first.id not in involving and second.id not in involving:
                continue
            conflict = await self._vote_on_pair(first, second)
            if conflict is not None:
                conflicts.append(conflict)
        return conflicts

    async def _vote_on_pair(
        self, first: EvidenceNode, second: EvidenceNode
    ) -> HypothesisConflict | None:
        pair = (first.id, second.id)
        hypotheses = "\n".join(
            f"- [{h.id}] ({h.source.value}, {h.category.value if h.category else 'general'}, "
            f"conf={h.confidence:.2f}): {h.content}"
            for h in (first, second)
        )
        prompt = CONFLICT_DETECTION_PROMPT.format(hypotheses=hypotheses)
        votes = []
        successful = 0
        for _ in range(self.ensemble_samples):
            try:
                result = await self.llm_client.chat_json([
                    {"role": "system", "content": "You are a conflict detection expert."},
                    {"role": "user", "content": prompt},
                ])
                vote = self._parse_vote(result, pair)
            except Exception as exc:
                logger.warning("Invalid conflict sample for %s: %s", pair, type(exc).__name__)
                continue
            successful += 1
            if vote is not None:
                votes.append(vote)

        # Keep k fixed even on transport or validation errors. A missing vote
        # cannot lower the quorum or silently decide an otherwise open pair.
        required = ceil(Decimal(str(self.conflict_threshold)) * self.ensemble_samples)
        missing = self.ensemble_samples - successful
        uncertain = len(votes) < required <= len(votes) + missing
        self.last_votes.append({
            "hypothesis_a_id": first.id,
            "hypothesis_b_id": second.id,
            "ensemble_samples": self.ensemble_samples,
            "successful_samples": successful,
            "votes": len(votes),
            "conflict_threshold": self.conflict_threshold,
            "required_votes": required,
            "confirmed": None if uncertain else len(votes) >= required,
        })
        if uncertain:
            raise ValueError(
                f"Inconclusive conflict vote for {pair}: {len(votes)} affirmative, "
                f"{successful}/{self.ensemble_samples} valid, {required} required"
            )
        if len(votes) < required:
            return None

        kind = Counter(v.conflict_type for v in votes).most_common(1)[0][0]
        return HypothesisConflict(
            hypothesis_a_id=first.id,
            hypothesis_b_id=second.id,
            conflict_type=kind,
            description=next(v.description for v in votes if v.conflict_type == kind),
            severity=fsum(v.severity for v in votes) / len(votes),
        )

    @staticmethod
    def _parse_vote(result: Any, pair: tuple[str, str]) -> HypothesisConflict | None:
        """An explicit empty list votes no. Only a valid entry for this pair votes yes."""
        if not isinstance(result, dict) or not isinstance(result.get("conflicts"), list):
            raise ValueError("Expected a conflicts list")
        if not result["conflicts"]:
            return None
        for entry in result["conflicts"]:
            if not isinstance(entry, dict):
                continue
            ids = (entry.get("hypothesis_a_id"), entry.get("hypothesis_b_id"))
            if ids != pair and ids != pair[::-1]:
                continue
            severity = entry.get("severity", 0.5)
            kind = entry.get("conflict_type", "contradiction")
            description = entry.get("description", "")
            if (type(severity) not in (int, float) or not 0 <= severity <= 1
                    or kind not in ("contradiction", "subsumption", "incompatibility")
                    or not isinstance(description, str)):
                continue
            # Stop at the first valid entry, even if the reverse follows.
            return HypothesisConflict(*pair, kind, description, float(severity))
        raise ValueError("No valid entry for the requested hypothesis pair")

    def add_conflict_edges(
        self, graph: EvidenceGraph, conflicts: list[HypothesisConflict]
    ) -> None:
        """Keep one DEBATE edge per direction, refreshing pairs voted on this round."""
        cleared = {
            (v["hypothesis_a_id"], v["hypothesis_b_id"])
            for v in self.last_votes if v["confirmed"] is False
        }
        existing = {}
        for edge in graph.get_edges_by_type(EdgeType.DEBATE):
            key = (edge.source_id, edge.target_id)
            if tuple(sorted(key)) in cleared or key in existing:
                graph.remove_edge(edge.id)
            else:
                existing[key] = edge

        hypothesis_ids = {h.id for h in graph.get_hypotheses()}
        for conflict in conflicts:
            a, b = conflict.hypothesis_a_id, conflict.hypothesis_b_id
            if a == b or a not in hypothesis_ids or b not in hypothesis_ids:
                raise ValueError("Conflict edges require two distinct hypotheses")
            for source, target in ((a, b), (b, a)):
                metadata = {
                    "conflict_type": conflict.conflict_type,
                    "description": conflict.description,
                }
                key = (source, target)
                if key in existing:
                    existing[key].weight = conflict.severity
                    existing[key].metadata.update(metadata)
                else:
                    edge = EvidenceEdge.create(
                        EdgeType.DEBATE, source, target, weight=conflict.severity, metadata=metadata
                    )
                    graph.add_edge(edge)
                    existing[key] = edge
