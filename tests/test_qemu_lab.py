import asyncio
import json
import re
from pathlib import Path

import httpx
import pytest

from Task1.vt_client import summary
from Task1.vt_client.client import VTClient
from Task2.iac.terraform import Terraform
from Task2.qemu_lab import contract, generate, synthesis, run_vm, operations
from test_qemu_contract import FakeCodexClient, adaptive_tcp_fixture
from Task2.validators.qemu_hvf import QemuProfile

SHA = "a" * 64


@pytest.fixture
def report():
    return {
        "file_report": {"data": {"id": SHA, "attributes": {
            "type_description": "ELF",
            "magic": "ELF 64-bit LSB executable, ARM aarch64, GNU/Linux",
            "popular_threat_classification": {"suggested_threat_label": "test-label"},
        }}},
        "behaviors": {"data": [{"attributes": {
            "sandbox_name": "Example Linux",
            "ip_traffic": [{"transport_layer_protocol": "TCP", "destination_ip": "203.0.113.13"}],
            "dns_lookups": [{"hostname": "never-use-this.invalid"}],
            "command_executions": ["untrusted-command"],
            "mitre_attack_techniques": [{"id": "T1059.004"}],
        }}]},
    }


def example():
    return QemuProfile.load(Path("Task2/profiles/qemu.yaml"))


def test_report_to_iac_uses_only_categories(report):
    data, spec = summary.summarize(report)
    assert data["transport_counts"] == {"tcp": 1}
    assert data["event_counts"]["dns_lookups"] == 1
    assert data["mitre_techniques"] == ["T1059.004"]
    inputs = contract.build_inputs(example(), spec, data, writable=False)
    assert inputs["protocols"] == ["dns", "tcp"]
    net = " ".join(run_vm.net_args([0, 1]))
    assert net.count("hubport,id=") == 4 and net.count("filter-dump") == 2
    for excluded in ("untrusted-command", "203.0.113.13", "never-use-this.invalid",
                     "user,id=", "hostfwd=", "vmnet-", "test-label", "VT_API_KEY"):
        assert excluded not in net + json.dumps(inputs)


def test_missing_sandbox_never_invents_a_protocol(report):
    report["behaviors"] = None
    data, spec = summary.summarize(report)
    assert data["sandboxes"] == [] and spec.network_constraints.protocols == []
    with pytest.raises(ValueError, match="No synthetic fallback"):
        contract.build_inputs(example(), spec, data, writable=False)


def test_incompatible_architecture_and_spoofed_id(report):
    attrs = report["file_report"]["data"]["attributes"]
    attrs["magic"] = "ELF 64-bit x86-64"
    _, spec = summary.summarize(report)
    with pytest.raises(ValueError, match="x64"):
        contract.build_inputs(example(), spec, {}, writable=False)
    report["file_report"]["data"]["id"] = 'bad"}'
    with pytest.raises(ValueError, match="SHA-256"):
        summary.summarize(report)


def test_live_path_only_uses_two_vt_gets(report, monkeypatch):
    seen = []

    def respond(request):
        assert request.headers["x-apikey"] == "test-key"
        assert request.method == "GET"
        seen.append(str(request.url))
        behavior = request.url.path.endswith("/behaviours")
        return httpx.Response(200, json=report["behaviors" if behavior else "file_report"])

    async def mock_client(self):
        if self._client is None:
            self._client = httpx.AsyncClient(transport=httpx.MockTransport(respond),
                                             headers={"x-apikey": self.config.api_key},
                                             base_url=self.config.api_base)
        return self._client

    monkeypatch.setenv("VT_API_KEY", "test-key")
    monkeypatch.setattr(VTClient, "_get_client", mock_client)
    assert asyncio.run(summary.fetch_report(SHA)) == report
    base = "https://www.virustotal.com/api/v3/files/" + SHA
    assert seen == [base, base + "/behaviours"]


def test_invalid_hash_before_request():
    with pytest.raises(ValueError, match="hash"):
        asyncio.run(summary.fetch_report("../files/other"))


def configure_tcp(monkeypatch, report):
    report["behaviors"]["data"][0]["attributes"]["dns_lookups"] = []
    data, spec = summary.summarize(report)
    inputs = contract.build_inputs(example(), spec, data, writable=False)
    client = FakeCodexClient(*adaptive_tcp_fixture(inputs))
    monkeypatch.setattr(synthesis, "CodexClient", lambda: client)
    return client


def test_offline_generation_is_reproducible(tmp_path, monkeypatch, report):
    (tmp_path / "Task2").mkdir()
    monkeypatch.setattr(generate, "ROOT", tmp_path)
    configure_tcp(monkeypatch, report)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    profile = Path("Task2/profiles/qemu.yaml")
    first = generate.generate(profile, report_path=path, backend="report")
    with pytest.raises(ValueError, match="successful reviewed run"):
        generate.generate(profile, replay=first)
    (tmp_path / ".tools").mkdir(exist_ok=True)
    (tmp_path / ".tools/terraform").touch()
    def plan(runner):
        graph = generate.preflight(runner.folder)
        (runner.folder / "lab.plan").write_bytes(b"mock")
        resources = [
            {"name": k, "address": "terraform_data." + k, "provider_name": "terraform.io/builtin/terraform",
             "values": {("triggers_replace" if k == "capture" else "input"): v}}
            for k, v in {**graph, "capture": graph}.items()
        ]
        return {"planned_values": {"root_module": {"resources": resources}}}
    monkeypatch.setattr(Terraform, "plan", plan)
    monkeypatch.setattr(operations, "CodexClient", lambda: FakeCodexClient({"action": "approve", "reason": "检查通过"}))
    assert generate.terraform(first, apply=False)["status"] == "planned"
    monkeypatch.setattr(synthesis, "CodexClient", lambda: pytest.fail("unexpected model call"))
    monkeypatch.setattr(generate, "fetch_report", lambda *_: pytest.fail("unexpected VT call"))
    second = generate.generate(profile, replay=first)
    assert generate.preflight(first) == generate.preflight(second)
    assert first != second
    assert (first / "main.tf.json").read_bytes() == (second / "main.tf.json").read_bytes()
    assert json.loads((first / "analysis.json").read_text())["source"] == "local VT report"
    assert json.loads((first / "spec.json").read_text())["network_constraints"]["domains"] == []


def test_openai_pipeline_keeps_endpoints_and_keys_local(tmp_path, monkeypatch, report):
    """Exercise all three Task1 roles and deliberation through a mocked HTTP boundary."""
    (tmp_path / "Task2").mkdir()
    monkeypatch.setattr(generate, "ROOT", tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-openai")
    monkeypatch.setenv("OPENAI_MODEL", "gpt-4.1-mini")
    monkeypatch.setenv("VT_API_KEY", "dummy-vt")
    codegen = configure_tcp(monkeypatch, report)
    profiles = {
        "StaticAnalysisAgent": [("os_version", "Linux", "gnu_linux_header"),
                                ("os_architecture", "64-bit ARM64", "architecture")],
        "BehaviorAnalysisAgent": [("network_protocol", "TCP", "transport_counts.tcp")],
        "ThreatIntelAgent": [("os_version", "Linux", "linux_sandbox")],
    }
    agents_seen = set()

    async def send(client, request, **kwargs):
        assert str(request.url) == "https://api.openai.com/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer dummy-openai"
        payload = json.loads(request.content)
        assert payload["model"] == "gpt-4.1-mini" and "max_completion_tokens" in payload
        for private in (SHA, "never-use-this.invalid", "203.0.113.13", "untrusted-command", "dummy-vt"):
            assert private not in request.content.decode()
        system, user = (msg["content"] for msg in payload["messages"])
        if "conflict detection" in system:
            reply = {"conflicts": []}
        elif "cross-validating" in system:
            reply = {"validations": [{"hypothesis_id": hid, "verdict": "neutral"}
                                     for hid in set(re.findall(r"hyp_[a-f0-9]{8}", user))]}
        else:
            agent = next(a for a in profiles if a in system)
            agents_seen.add(agent)
            category = "hypotheses" if "generating" in system else "observations"
            ids = re.findall(r"obs_[a-f0-9]{8}", user)
            reply = {category: [{"category": key, "content": value, "confidence": 0.9, "evidence_type": field,
                                 "supporting_observations": ids[i:i+1]}
                                for i, (key, value, field) in enumerate(profiles[agent])]}
        return httpx.Response(200, request=request, json={
            "choices": [{"message": {"content": json.dumps(reply)}}],
        })

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    source = tmp_path / "report.json"
    source.write_text(json.dumps(report))
    output = generate.generate(Path("Task2/profiles/qemu.yaml"),
                               report_path=source, backend="openai")
    assert agents_seen == set(profiles)
    spec = json.loads((output / "spec.json").read_text())
    assert spec["os_requirements"]["architecture"] == "arm64"
    assert spec["network_constraints"]["protocols"] == ["tcp"]
    assert spec["metadata"]["grounded_extension_size"] == 4
    assert spec["qemu"]["segments"] == [["tcp"]]
    for prompt in codegen.prompts:
        for private in (SHA, "203.0.113.13", "untrusted-command", "dummy-vt", "dummy-openai"):
            assert private not in prompt
    trace = generate.read(output, "trace.json")
    assert trace["graph_checked"]
    con, = trace["resources"]["terraform_data.echo"]["conclusions"]
    assert trace["conclusions"][con]["fields"] == ["transport_counts.tcp"]
    changed = generate.read(output, "graph.json")
    changed["edges"] = [e for e in changed["edges"] if e["type"] != "validation"]
    (output / "graph.json").write_text(json.dumps(changed))
    with pytest.raises(ValueError, match="evidence graph"):
        generate.trace(output, generate.read(output, "approved.json")["resources"])
    assert spec["metadata"]["deliberation_rounds"] == 1
    assert json.loads((output / "graph.json").read_text())["statistics"]["total_nodes"] > 10
    deliberation = json.loads((output / "deliberation.json").read_text())
    assert deliberation["cross_validations"][0]["validations"]
    assert "dummy-openai" not in (output / "main.tf.json").read_text()


def test_rebuild_from_spec_only_calls_stage_two(tmp_path, monkeypatch, report):
    (tmp_path / "Task2").mkdir()
    monkeypatch.setattr(generate, "ROOT", tmp_path)
    monkeypatch.setattr(generate, "fetch_report", lambda _: pytest.fail("unexpected request"))
    monkeypatch.setattr(generate, "analyze", lambda *_: pytest.fail("unexpected model call"))
    codegen = configure_tcp(monkeypatch, report)
    _, spec = summary.summarize(report)
    output = generate.generate(Path("Task2/profiles/qemu.yaml"), spec=spec)
    result = generate.result_manifest(output, apply=False)
    assert result["status"] == "planned"
    assert result["probes"] == ["tcp"] and len(codegen.prompts) == 2
    assert "traffic.pcap" not in result["files"]


def test_operator_cannot_authorize_extra_steps(tmp_path, monkeypatch):
    client = FakeCodexClient({"action": "revise", "reason": "invalid"})
    monkeypatch.setattr(operations, "CodexClient", lambda: client)
    with pytest.raises(ValueError, match="operator decision"):
        operations.review(tmp_path, "capture", {}, can_revise=True)


def test_operator_revision_honors_limit(tmp_path, monkeypatch, report):
    (tmp_path / "Task2").mkdir()
    monkeypatch.setattr(generate, "ROOT", tmp_path)
    configure_tcp(monkeypatch, report)
    _, spec = summary.summarize(report)
    initial = generate.generate(Path("Task2/profiles/qemu.yaml"), spec=spec)
    client = configure_tcp(monkeypatch, report)
    monkeypatch.setattr(generate, "terraform", lambda new, *, apply: (new, apply))
    decision = {"action": "revise", "reason": "capacity 调整容量 private-review-detail"}
    new, applied = generate.redesign(initial, decision, apply=False)
    assert not applied and initial != new and "Adjust resource sizing" in client.prompts[0]
    assert "private-review-detail" not in client.prompts[0]
    with pytest.raises(ValueError, match="revision limit"):
        generate.redesign(new, decision, apply=True)
    with pytest.raises(ValueError, match="stopped"):
        generate.redesign(initial, {"action": "stop"}, apply=True)
