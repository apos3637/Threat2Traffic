"""An operator may approve verified plans, request a bounded revision, or stop."""

import asyncio
import json
from pathlib import Path

from Task1.utils.codex_client import CodexClient
from .adapter import PlatformAdapter
from .artifacts import read, require, write_json


_DESIGN_CHANGES = {
    "placement": "Review placement and change grouping to preserve isolation and avoid conflicts.",
    "capacity": "Adjust resource sizing within the supplied minimum and available capacity.",
    "coverage": "Recheck the required services and explain any allowed omissions against the evidence.",
    "dependencies": "Reconcile the selected implementations with the allowed dependencies.",
    "workload": "Adjust the workload to fit the approved limits and observed requirements.",
}


def design_change(reason):
    """Translate only the operator's category, never its free-form explanation."""
    category = reason.partition(" ")[0].lower()
    return _DESIGN_CHANGES.get(category, "Review placement, sizing and coverage against the supplied constraints.")


PROMPT = """Review the typed evidence for this Terraform training environment.
Never waive adapter checks. At plan, approve an adequate plan or stop. At failure
with a Terraform diagnostic, revise only if the code can be corrected without
changing the design. At other failures, revise only for a fixable design issue.
After deployment, accept only verified results. Choose one permitted action.
Return exactly 'action' and 'reason' (one short Chinese sentence citing decisive
inputs). Never return code, paths, commands, network addresses or credentials.
For a design revision only, prefix reason with one category and a space:
placement, capacity, coverage, dependencies or workload.
"""


def review(adapter: PlatformAdapter, folder: Path, stage: str, evidence: dict, *,
           can_revise=False, client_factory=CodexClient) -> dict:
    if stage in ("plan", "failure"):
        actions = ["approve", "stop"] if stage == "plan" else ["stop"]
        if can_revise:
            actions.append("revise")
    else:
        require(stage == adapter.apply_stage, "Unexpected verification stage")
        actions = ["accept", "stop"]
    context = {"stage": stage, "permitted_actions": actions, "evidence": evidence}
    prompt = PROMPT + adapter.review_guidance + "\n" + json.dumps(context, sort_keys=True)
    client = client_factory()

    async def decide():
        try:
            return await client.chat_json([{"role": "user", "content": prompt}], infrastructure=True)
        finally:
            await client.close()

    print(f"Codex CLI: reviewing {stage}", flush=True)
    verdict = asyncio.run(decide())
    require(set(verdict) == {"action", "reason"} and verdict["action"] in actions
            and isinstance(verdict["reason"], str) and 0 < len(verdict["reason"]) <= 600,
            "Invalid Codex operator decision")
    path = folder / "operations.json"
    history = read(folder, path.name) if path.exists() else {"decisions": []}
    history["decisions"].append({**context, **verdict, **client.receipts[-1]})
    write_json(path, history)
    return verdict
