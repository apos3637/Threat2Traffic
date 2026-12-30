"""The extension boundary for trusted, explicitly selected Terraform platforms."""

from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .analysis import Analysis


class ConstraintViolation(ValueError):
    """A validation error with an explicitly model-safe diagnostic."""

    def __init__(self, message, *, location, error_type, hint):
        super().__init__(message)
        self.diagnostic = {"location": location, "error_type": error_type, "hint": hint or message}


def check_field(condition, message, *, location, error_type="constraint", hint=None):
    """Use only fixed guidance and validated field names in the public diagnostic."""
    if not condition:
        raise ConstraintViolation(message, location=location, error_type=error_type, hint=hint)


class PlatformAdapter[Profile](ABC):
    """One instance per invocation. Implementations own all target-specific policy.

    Keep build_inputs(), terraform_context(), repair_document(), field diagnostics
    and review evidence typed and free of secrets or raw report data.
    Validation hooks must raise on unsupported inputs, including unknown fields.
    """

    name: str
    version = 1  # Increment for incompatible resource or replay contracts.
    design_prompt: str
    terraform_prompt: str
    review_guidance = ""
    apply_stage: str | None = None  # Plan-only by default.
    supports_replay = False
    retry_after_apply = False  # Never auto-retry persistent deployments.

    @abstractmethod
    def load_profile(self, path: Path) -> Profile:
        """Read platform configuration locally. Never send the raw profile to the model."""

    @abstractmethod
    def build_inputs(self, profile: Profile, analysis: "Analysis") -> dict:
        """Check feasibility and return sanitized, evidence-backed design constraints."""

    def replay_inputs(self, profile: Profile, analysis: "Analysis", previous: dict) -> dict:
        """Rebuild constraints from verified evidence, including older design formats."""
        return self.build_inputs(profile, analysis)

    def source_metadata(self, profile: Profile) -> dict:
        """Optional non-secret metadata to add to the source ledger."""
        return {}

    @abstractmethod
    def check_design(self, design: dict, inputs: dict) -> None:
        """Validate requirements.json before any IaC is requested."""

    def spec_extension(self, design: dict, inputs: dict) -> dict:
        """Stored under the platform name, never in the portable Task1 spec."""
        return design

    def terraform_context(self, design: dict, inputs: dict) -> dict:
        """The approved values the code generator needs, excluding model prose."""
        return {key: value for key, value in design.items() if key != "rationale"}

    def repair_document(self, filename: str, doc: dict, inputs: dict) -> dict:
        """Default to the public vocabulary of this prompt. Never echo arbitrary strings.

        Adapters with dynamic labels and references can supply a stricter typed view.
        """
        prompt = self.design_prompt if filename == "requirements.json" else self.terraform_prompt
        words = set(re.findall(r"\b[a-zA-Z][a-zA-Z0-9_]*\b", prompt))

        def project(value, depth=0):
            if depth < 8 and isinstance(value, dict):
                return {k: project(v, depth + 1) for k, v in value.items() if k in words and not
                        re.search(r"secret|token|password|credential|key|command|script|environment", k, re.I)}
            if depth < 8 and isinstance(value, list):
                return [project(v, depth + 1) for v in value[:32]]
            if type(value) is int and abs(value) <= 1_000_000:
                return value
            if isinstance(value, str) and (value in words or
                    (re.fullmatch(r"\$\{[a-zA-Z0-9_.]+\}", value) and value in prompt)):
                return value
            return None

        return project(doc)

    @abstractmethod
    def parameters(self, design: dict, inputs: dict) -> dict:
        """Render typed terraform.tfvars.json values."""

    @abstractmethod
    def validate_iac(self, doc: dict, design: dict, inputs: dict) -> dict:
        """Check the entire Terraform document before init. Return expected resources."""

    @abstractmethod
    def check_plan(self, plan: dict, resolved: dict) -> None:
        """Compare terraform show -json to the expected resources before approval."""

    def terraform_env(self) -> dict[str, str]:
        """Additional local Terraform environment only. Never persisted by the core."""
        return {}

    def stage(self, folder: Path, resolved: dict, tools: Path, *, offline: bool) -> list[str]:
        """Stage any trusted runtime dependencies and return their local basenames."""
        return []

    def check_runtime(self, folder: Path, resolved: dict) -> None:
        """Recheck any staged files against trusted sources."""

    def check_apply(self) -> None:
        """Check host requirements before executing an explicitly requested apply."""

    # Implement verify_apply(self, folder, design) to return sanitized measurements.
    verify_apply: Callable[[Path, dict], dict] | None = None

    def review_evidence(self, inputs: dict, resolved: dict) -> dict:
        return {"inputs": inputs, "resource_count": len(resolved)}

    def failure_evidence(self, folder: Path) -> dict:
        """Only return typed diagnostic signals. Never forward raw logs."""
        return {}

    def trace_details(self, folder: Path, resolved: dict, paths: dict, *, status: str) -> dict:
        """Map platform resource decisions to the core's verified conclusion IDs."""
        return {"resources": sorted(resolved)}

    def result_details(self, folder: Path, *, measurements: dict | None) -> dict:
        return {"measurements": measurements} if measurements is not None else {}

    def accepts_legacy(self, folder: Path) -> bool:
        """Only the original adapter can opt into its pre-versioned run format."""
        return False
