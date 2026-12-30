"""Offline repair tests. Only Terraform's built-in language is used for real plans."""

import asyncio
from copy import deepcopy
import json
from pathlib import Path
import subprocess

import pytest

from Task2.iac.artifacts import ROOT, preflight, read, write_json
from Task2.iac.pipeline import Pipeline
from Task2.iac.terraform import Terraform, failure_diagnostic
from Task2.qemu_lab import prompts, synthesis
from Task2.validators.syntax_validator import TerraformValidator
from test_platform_pipeline import APPROVE, DESIGN, DOCUMENT, SPEC, approved_plan, plugin, stub_terraform_binary
from test_qemu_contract import FakeCodexClient, create_tcp_fixture, inputs


def feedback(message, prompt):
    return json.loads(message.split(prompt, 1)[1])["repair_feedback"]


def test_each_feedback_uses_only_last_safe_draft(tmp_path, inputs, monkeypatch):
    design, doc = create_tcp_fixture(inputs)
    bad_design = {**design, "rationale": "sensitive-prose", "password": "sensitive-design"}
    bad_edge = deepcopy(doc)
    edge = "${terraform_data.old_draft_marker.input.slot}"
    bad_edge["resource"]["terraform_data"]["echo"]["input"]["link"] = edge
    unsafe = deepcopy(doc)
    unsafe["resource"]["terraform_data"]["capture"]["provisioner"]["local-exec"].update(
        command="sensitive-command", environment={"secret": "sensitive-env"})
    unsafe["provider"] = {"sensitive-provider": {"token": "sensitive-token"}}
    client = FakeCodexClient(bad_design, design, bad_edge, unsafe, '{"broken":"sensitive-json"', doc)
    monkeypatch.setattr(synthesis, "CodexClient", lambda: client)
    asyncio.run(synthesis.synthesize(tmp_path, inputs))

    correction = feedback(client.prompts[1], prompts.DESIGN)
    assert correction["previous_document"]["services"] == design["services"]
    assert correction["diagnostic"]["error_type"] == "schema"
    repair = feedback(client.prompts[3], prompts.TERRAFORM)
    assert repair["previous_document"]["resource"]["terraform_data"]["echo"]["input"]["link"] == edge
    issue = repair["diagnostic"]
    assert issue["location"] == "$.resource.terraform_data.echo.input.link"
    assert issue["error_type"] == "reference" and ".input.slot" in issue["hint"]
    assert "old_draft_marker" not in client.prompts[4]
    assert "provisioner" not in json.dumps(feedback(client.prompts[4], prompts.TERRAFORM))
    broken = feedback(client.prompts[5], prompts.TERRAFORM)
    assert broken["previous_document"] is None
    assert broken["diagnostic"]["error_type"] == "invalid_json"
    assert broken["diagnostic"]["location"].startswith("1:")
    audit = read(tmp_path, "generation.json")
    assert audit["attempts"][2]["diagnostic"] == issue
    assert "sensitive-" not in " ".join(client.prompts) + json.dumps(audit)


def test_default_budget_is_eight_corrections_per_document(tmp_path, inputs, monkeypatch):
    design, doc = create_tcp_fixture(inputs)
    replies = [{}] * 8 + [design] + [{}] * 8 + [doc]
    client = FakeCodexClient(*replies)
    monkeypatch.setattr(synthesis, "CodexClient", lambda: client)
    asyncio.run(synthesis.synthesize(tmp_path, inputs))
    audit = read(tmp_path, "generation.json")
    assert audit["max_repairs"] == 8
    assert [a["attempt"] for a in audit["attempts"] if a["accepted"]] == [9, 9]
    assert len(client.prompts) == len(replies)


def test_external_adapter_failure_is_untrusted_by_default(tmp_path, plugin, monkeypatch):
    def check(doc, design, inputs):
        if doc != DOCUMENT:
            raise ValueError("sensitive-provider-error")
        return {"selected": design["slots"]}

    monkeypatch.setattr(plugin, "validate_iac", check)
    rejected = {"output": {"selected": {"value": "sensitive-expression"}}, "password": "sensitive-key"}
    client = FakeCodexClient(DESIGN, rejected, DOCUMENT)
    folder = Pipeline(plugin, root=tmp_path, client_factory=lambda: client).generate(tmp_path / "capacity", spec=SPEC)
    correction = feedback(client.prompts[-1], plugin.terraform_prompt)
    assert correction["previous_document"] == {"output": {"selected": {"value": None}}}
    assert "sensitive-" not in client.prompts[-1] + (folder / "generation.json").read_text()


def test_unknown_terraform_messages_and_foreign_paths_are_not_repeated():
    error = {"severity": "error", "summary": "sensitive-provider-output",
             "range": {"filename": "sensitive-path", "start": {"line": 12, "column": 3}}}
    issue = failure_diagnostic("validate", json.dumps({"diagnostics": [error]}), "sensitive-stderr")
    assert issue["location"] == "$" and issue["error_type"] == "terraform_validate"
    assert "sensitive-" not in json.dumps(issue)


@pytest.mark.usefixtures("stub_terraform_binary")
def test_validate_and_plan_repair_same_design_and_budget(plugin, tmp_path, monkeypatch):
    revise = {"action": "revise", "reason": "sensitive-review-prose"}
    client = FakeCodexClient(DESIGN, {}, DOCUMENT, revise, DOCUMENT, revise, DOCUMENT, APPROVE)
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: client, max_repairs=3)
    first = pipeline.generate(tmp_path / "capacity", spec=SPEC)
    folders = []

    def run(args, cwd, **kwargs):
        command = args[1]
        if command == "init":
            folders.append(cwd)
        if command in ("validate", "plan"):
            assert "-json" in args
        if (len(folders), command) in ((1, "validate"), (2, "plan")):
            error = {"severity": "error", "summary": "Unsupported argument", "detail": "sensitive-detail",
                     "range": {"filename": "main.tf.json", "start": {"line": 7, "column": 4}},
                     "snippet": {"code": "sensitive-snippet"}}
            raw = (json.dumps({"diagnostics": [error]}, indent=2) if command == "validate"
                   else '{}\n' + json.dumps({"type": "diagnostic", "diagnostic": error}) + '\n')
            return subprocess.CompletedProcess(args, 1, raw, "sensitive-stderr")
        if command == "plan":
            (cwd / "lab.plan").write_bytes(b"plan")
        assert command in ("init", "validate", "plan", "show")
        plan = {"planned_values": {"outputs": {"selected": {"value": 2}}}}
        return subprocess.CompletedProcess(args, 0, json.dumps(plan) if command == "show" else "", "")

    monkeypatch.setattr(subprocess, "run", run)
    result = pipeline.terraform(first)
    last = Path(result["directory"])
    assert result["status"] == "planned" and len(set(folders)) == 3
    assert folders[0] == first and folders[-1] == last
    assert preflight(plugin, last) == {"selected": 2}
    assert (first / "requirements.json").read_bytes() == (last / "requirements.json").read_bytes()
    assert read(first, "generation.json")["attempts"][-1]["accepted"]
    attempts = read(last, "generation.json")["attempts"]
    assert [a["accepted"] for a in attempts] == [True, False, False, False, True]
    assert [a["attempt"] for a in attempts] == [1, 1, 2, 3, 4]
    for i, stage in ((4, "terraform_validate"), (6, "terraform_plan")):
        correction = feedback(client.prompts[i], plugin.terraform_prompt)
        assert correction["previous_document"] == DOCUMENT
        issue = correction["diagnostic"]
        assert issue["stage"] == stage and issue["location"] == "7:4" and issue["error_type"] == "schema"
        assert issue["hint"] in client.prompts[i - 1]  # operator saw the same bounded diagnostic
    assert "sensitive-" not in " ".join(client.prompts) + json.dumps(attempts)
    assert [read(f, "operations.json")["decisions"][0]["action"] for f in folders] == ["revise", "revise", "approve"]


@pytest.mark.usefixtures("stub_terraform_binary")
@pytest.mark.parametrize("stop", [True, False])
def test_stop_or_spent_budget_cannot_launch_another_generation(plugin, tmp_path, monkeypatch, stop):
    replies = [DESIGN, DOCUMENT, {"action": "stop", "reason": "终止"}] if stop else [DESIGN, {}, DOCUMENT]
    client = FakeCodexClient(*replies)
    pipeline = Pipeline(plugin, root=tmp_path, client_factory=lambda: client, max_repairs=1)
    folder = pipeline.generate(tmp_path / "capacity", spec=SPEC)

    def fail(self):
        raise subprocess.CalledProcessError(1, ["terraform", "plan"], stderr="private-stderr")

    monkeypatch.setattr(Terraform, "plan", fail)
    with pytest.raises(subprocess.CalledProcessError):
        pipeline.terraform(folder)
    assert not list(folder.parent.glob("lab-rev-*"))
    assert not (folder / "run.json").exists()
    assert len(client.prompts) == len(replies) and "private-stderr" not in " ".join(client.prompts)


def test_replay_failure_does_not_start_a_repair(tmp_path, approved_plan, monkeypatch):
    pipeline, folder = approved_plan
    pipeline.client_factory = lambda: pytest.fail("Replay must not call a model")
    replay = pipeline.generate(tmp_path / "capacity", replay=folder)

    def fail(self):
        raise subprocess.CalledProcessError(1, ["terraform", "validate"])

    monkeypatch.setattr(Terraform, "plan", fail)
    with pytest.raises(subprocess.CalledProcessError):
        pipeline.terraform(replay)
    assert not list(replay.parent.glob("lab-rev-*"))


@pytest.mark.skipif(not TerraformValidator.is_available(), reason="Real Terraform required")
@pytest.mark.parametrize("command, expression", [
    ("validate", "${var.undeclared}"), ("plan", "${var.slots[1]}"),
])
def test_real_terraform_failure_is_typed(tmp_path, plugin, command, expression):
    write_json(tmp_path / "main.tf.json", {"variable": {"slots": {"type": "list(number)"}},
                                           "output": {"selected": {"value": expression}}})
    write_json(tmp_path / "terraform.tfvars.json", {"slots": [1]})
    with pytest.raises(subprocess.CalledProcessError) as exc:
        Terraform(ROOT, tmp_path, plugin).plan()
    assert exc.value.cmd[1] == command
    issue = failure_diagnostic(command, exc.value.stdout, exc.value.stderr)
    assert issue["location"] != "$" and issue["error_type"] == "reference"
    assert not (tmp_path / "terraform.tfstate").exists()
