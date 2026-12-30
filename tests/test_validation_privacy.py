"""Standalone validation must keep provider credentials out of CLI diagnostics."""

import asyncio
import json
from unittest.mock import AsyncMock, Mock

import pytest

from Task2.validators.semantic_validator import SemanticValidator
from Task2.validators.syntax_validator import SyntaxValidator, TerraformBundle
from test_platform_validation import bundle_files


TOKEN = 'SYNTHETIC-"provider"-value'


@pytest.mark.parametrize("validator, stage", [
    (SyntaxValidator, "init"), (SyntaxValidator, "validate"), (SyntaxValidator, "text"),
    (SemanticValidator, "init"), (SemanticValidator, "plan"), (SemanticValidator, "show"),
    (SemanticValidator, "check_plan"),
])
def test_provider_errors_are_redacted_before_display(bundle_files, monkeypatch, validator, stage):
    path, adapter = bundle_files
    adapter.terraform_env.return_value = {"FIXTURE_TOKEN": TOKEN}
    if stage == "check_plan":
        adapter.check_plan.side_effect = ValueError(f"Unexpected result {TOKEN}")

    async def launch(binary, command, *args, env, **kwargs):
        assert env["FIXTURE_TOKEN"] == TOKEN
        out, err, code = b"", b"", 0
        if stage == "validate" and command == "validate":
            out = json.dumps({"valid": False, "diagnostics": [{
                "severity": "error", "summary": TOKEN, "detail": TOKEN,
                "range": {"filename": TOKEN, "start": {"line": 2, "column": 7}},
            }]}).encode()
            code = 1
        elif stage == "text" and command == "validate":
            out, code = f"Error: missing {json.dumps(TOKEN)}".encode(), 1
        elif command == stage:
            # Truncating first would leave a credential prefix in the output.
            err, code = ("x" * 490 + TOKEN).encode(), 1
        elif command == "validate":
            out = b'{"valid": true}'
        elif command == "show":
            out = json.dumps({"observed": TOKEN}).encode()
        return Mock(returncode=code, communicate=AsyncMock(return_value=(out, err)))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", launch)
    result = asyncio.run(validator().validate(TerraformBundle(path, adapter)))
    assert not result.valid and "[redacted]" in result.feedback
    assert "SYNTHETIC" not in result.feedback + json.dumps(result.to_dict())
    if stage == "validate":
        assert (result.errors[0].line, result.errors[0].column) == (2, 7)
    if stage == "check_plan":
        # Never redact a successful show before the adapter checks the real plan.
        adapter.check_plan.assert_called_once_with({"observed": TOKEN}, {"expected": 2})
