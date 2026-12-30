"""Evidence Graph construction invariant checking."""

from typing import List, Tuple
from dataclasses import dataclass
from enum import Enum
from graphlib import TopologicalSorter, CycleError

from .models import NodeType, EdgeType, EvidenceNode, EvidenceEdge
from .graph import EvidenceGraph


class InvariantViolationType(str, Enum):
    """Types of invariant violations."""
    INVALID_EDGE_SOURCE = "invalid_edge_source"
    INVALID_EDGE_TARGET = "invalid_edge_target"
    OBSERVATION_MODIFIED = "observation_modified"
    HYPOTHESIS_NO_SUPPORT = "hypothesis_no_support"
    CONCLUSION_NO_VALIDATION = "conclusion_no_validation"
    INCOMPLETE_REASONING = "incomplete_reasoning"
    INVALID_VALIDATION = "invalid_validation"
    CYCLE_DETECTED = "cycle_detected"


@dataclass
class InvariantViolation:
    """Represents an invariant violation."""
    violation_type: InvariantViolationType
    description: str
    node_id: str = None
    edge_id: str = None


class GraphInvariantChecker:
    """Validate evidence types, grounded hypotheses, revisions and final decisions."""

    # Valid edge patterns: (source_type, target_type) for each edge_type
    VALID_EDGE_PATTERNS = {
        EdgeType.SUPPORTS: [(NodeType.OBSERVATION, NodeType.HYPOTHESIS)],
        EdgeType.DEBATE: [(NodeType.HYPOTHESIS, NodeType.HYPOTHESIS)],
        EdgeType.INPUT: [(NodeType.HYPOTHESIS, NodeType.REASONING)],
        EdgeType.MODIFICATION: [(NodeType.REASONING, NodeType.HYPOTHESIS)],
        EdgeType.VALIDATION: [(NodeType.HYPOTHESIS, NodeType.CONCLUSION)],
    }

    def __init__(self, graph: EvidenceGraph):
        self.graph = graph

    def check_all(self, *, accepted: set[str] | None = None) -> List[InvariantViolation]:
        """Pass accepted hypothesis IDs when validating a completed graph."""
        violations = []
        violations.extend(self.check_edge_type_constraints())
        violations.extend(self.check_observation_immutability())
        violations.extend(self.check_hypothesis_support())
        violations.extend(self.check_reasoning_completeness())
        violations.extend(self.check_conclusion_validation(accepted))
        return violations

    def check_edge_type_constraints(self) -> List[InvariantViolation]:
        """Check that edges connect valid node types."""
        violations = []

        for edge in self.graph._edges.values():
            source_node = self.graph.get_node(edge.source_id)
            target_node = self.graph.get_node(edge.target_id)

            if not source_node or not target_node:
                violations.append(InvariantViolation(
                    violation_type=InvariantViolationType.INVALID_EDGE_SOURCE,
                    description=f"Edge {edge.id} references non-existent node",
                    edge_id=edge.id,
                ))
                continue

            valid_patterns = self.VALID_EDGE_PATTERNS.get(edge.edge_type, [])
            is_valid = any(
                source_node.node_type == src_type and target_node.node_type == tgt_type
                for src_type, tgt_type in valid_patterns
            )

            if not is_valid:
                violations.append(InvariantViolation(
                    violation_type=InvariantViolationType.INVALID_EDGE_SOURCE,
                    description=(
                        f"Edge {edge.id} ({edge.edge_type.value}) connects "
                        f"{source_node.node_type.value} -> {target_node.node_type.value}, "
                        f"but should be one of {valid_patterns}"
                    ),
                    edge_id=edge.id,
                ))

        return violations

    def check_observation_immutability(self) -> List[InvariantViolation]:
        """No incoming edges are allowed on an observation."""
        return [
            InvariantViolation(InvariantViolationType.OBSERVATION_MODIFIED,
                               f"Observation {obs.id} has incoming edges", node_id=obs.id)
            for obs in self.graph.get_observations() if self.graph.get_incoming_edges(obs.id)
        ]

    def check_hypothesis_support(self) -> List[InvariantViolation]:
        """Every derivation must end at observations. Debate cycles are legitimate."""
        violations = []
        derivations = TopologicalSorter()
        for hyp in self.graph.get_hypotheses():
            incoming = self.graph.get_incoming_edges(hyp.id)
            if not any(e.edge_type in (EdgeType.SUPPORTS, EdgeType.MODIFICATION) for e in incoming):
                violations.append(InvariantViolation(
                    InvariantViolationType.HYPOTHESIS_NO_SUPPORT,
                    f"Hypothesis {hyp.id} has neither support nor a revision", node_id=hyp.id,
                ))
            for edge in incoming:
                if edge.edge_type == EdgeType.MODIFICATION:
                    parents = self.graph.get_input_hypotheses_for_reasoning(edge.source_id)
                    derivations.add(hyp.id, *(p.id for p in parents))
        try:
            derivations.prepare()
        except CycleError as exc:
            violations.append(InvariantViolation(InvariantViolationType.CYCLE_DETECTED,
                                                 f"Cyclic revision chain {exc.args[1]}"))
        return violations

    def check_reasoning_completeness(self) -> List[InvariantViolation]:
        violations = []
        for node in self.graph.get_reasoning_nodes():
            inputs = {h.id for h in self.graph.get_input_hypotheses_for_reasoning(node.id)}
            outputs = self.graph.get_modified_hypotheses_from_reasoning(node.id)
            if len(inputs) < 2 or len(outputs) != 1:
                violations.append(InvariantViolation(
                    InvariantViolationType.INCOMPLETE_REASONING,
                    f"{node.id} requires distinct inputs from at least two hypotheses and one revision",
                    node_id=node.id,
                ))
        return violations

    def check_conclusion_validation(self, accepted: set[str] | None = None) -> List[InvariantViolation]:
        """One validation per accepted hypothesis and one faithful conclusion per validation."""
        violations = []
        validated = set()
        for con in self.graph.get_conclusions():
            edges = [e for e in self.graph.get_incoming_edges(con.id) if e.edge_type == EdgeType.VALIDATION]
            if len(edges) != 1:
                violations.append(InvariantViolation(
                    InvariantViolationType.CONCLUSION_NO_VALIDATION,
                    f"Conclusion {con.id} must have exactly one validation", node_id=con.id,
                ))
                continue
            hid = edges[0].source_id
            hyp = self.graph.get_node(hid)
            if (hid in validated or con.metadata.get("source_hypothesis", hid) != hid
                    or con.metadata.get("required") != hyp.metadata.get("required")
                    or con.metadata.get("source_agent", hyp.source.value) != hyp.source.value
                    or (con.category, con.content, con.confidence) != (hyp.category, hyp.content, hyp.confidence)):
                violations.append(InvariantViolation(
                    InvariantViolationType.INVALID_VALIDATION,
                    f"Duplicate or inconsistent conclusion for {hid}", node_id=con.id,
                ))
            validated.add(hid)
        if accepted is not None and validated != accepted:
            violations.append(InvariantViolation(
                InvariantViolationType.INVALID_VALIDATION,
                "Validation edges differ from the grounded extension",
            ))
        return violations

    def is_valid(self) -> bool:
        """Check if graph satisfies all invariants."""
        return len(self.check_all()) == 0

    def validate_edge_addition(
        self,
        edge_type: EdgeType,
        source_id: str,
        target_id: str,
    ) -> Tuple[bool, str]:
        """Validate before adding an edge.

        Returns (is_valid, error_message).
        """
        source_node = self.graph.get_node(source_id)
        target_node = self.graph.get_node(target_id)

        if not source_node:
            return False, f"Source node {source_id} not found"
        if not target_node:
            return False, f"Target node {target_id} not found"

        valid_patterns = self.VALID_EDGE_PATTERNS.get(edge_type, [])
        is_valid = any(
            source_node.node_type == src_type and target_node.node_type == tgt_type
            for src_type, tgt_type in valid_patterns
        )

        if not is_valid:
            expected = ", ".join(f"{s.value}->{t.value}" for s, t in valid_patterns)
            actual = f"{source_node.node_type.value}->{target_node.node_type.value}"
            return False, f"Invalid edge: {actual}. Expected: {expected}"

        # Check observation immutability
        if edge_type == EdgeType.MODIFICATION and target_node.node_type == NodeType.OBSERVATION:
            return False, "Cannot modify observations"

        return True, ""
