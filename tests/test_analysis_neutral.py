"""Offline checks for report, agent evidence and model transport boundaries."""

import asyncio
import hashlib
import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from Task1.agents.static_agent import StaticAnalysisAgent
from Task1.evidence_graph.graph import EvidenceGraph
from Task1.utils.codex_client import CodexClient
from Task1.vt_client.summary import PROTOCOL_FIELDS, agent_inputs, protocol_counts, summarize


def report(machine):
    return {
        "file_report": {"data": {"id": "e" * 64, "attributes": {
            "magic": f"ELF {machine}, GNU/Linux, private-marker",
            "last_analysis_stats": {"malicious": 3, "suspicious": "private-marker"},
            "popular_threat_classification": {"suggested_threat_label": "private-marker"},
        }}},
        "behaviors": {"data": [{"attributes": {
            "sandbox_name": "Linux private-marker",
            "command_executions": ["private-marker"],
            "http_conversations": [{"url": "https://private-marker.invalid"}],
            "ip_traffic": [{"transport_layer_protocol": "UDP", "destination_ip": "192.0.2.5"},
                           {"transport_layer_protocol": "private-marker"}],
            "mitre_attack_techniques": [{"id": "T1059.004"}, {"id": "private-marker"}],
        }}]},
    }


def test_training_scope_stays_limited_to_elf():
    data = report("x86-64")
    data["file_report"]["data"]["attributes"]["magic"] = "PE32+ executable"
    with pytest.raises(ValueError, match="ELF"):
        summarize(data)


@pytest.mark.parametrize("machine,expected", [
    ("x86-64", "x64"), ("80386", "x86"), ("ARM", "arm"), ("aarch64", "arm64"),
    ("64-bit", "unknown"),
])
def test_report_keeps_observed_architecture_and_redacts_agent_inputs(machine, expected):
    summary, spec = summarize(report(machine))
    static, behavior, threat = agent_inputs(summary, spec)
    assert static == {"format": "ELF", "architecture": expected, "gnu_linux_header": True}
    assert spec.os_requirements.family.value == "linux"
    assert not spec.os_requirements.specific_versions and not spec.software_dependencies
    assert not spec.network_constraints.requires_internet
    assert [p.value for p in spec.network_constraints.protocols] == ["http", "udp"]
    assert protocol_counts(summary) == {"dns": 0, "http": 1, "tcp": None, "udp": 1}
    assert protocol_counts(behavior) == protocol_counts(summary)
    assert behavior["transport_counts"]["other"] == 1
    assert threat == {"linux_sandbox": True, "engine_counts": {"malicious": 3},
                      "mitre_ids": ["T1059.004"]}
    assert summary["threat_label"] == "private-marker"
    sanitized = json.dumps([static, behavior, threat])
    for private in ("private-marker", "192.0.2.5", spec.sample_hash):
        assert private not in sanitized


def test_training_hypothesis_cites_the_report_field():
    static, *_ = agent_inputs(*summarize(report("x86-64")))
    graph = EvidenceGraph()
    prompts = []

    async def respond(messages):
        prompts.append(messages[-1]["content"])
        if len(prompts) == 1:
            return {"observations": [{"content": "x64", "category": "os_architecture",
                                      "evidence_type": "architecture", "raw_data": "untrusted"}]}
        observation, = graph.get_observations()
        assert observation.id in prompts[-1]
        return {"hypotheses": [{"content": "Requires x64", "category": "os_architecture",
                                "confidence": 1, "supporting_observations": [observation.id]}]}

    model = AsyncMock()
    model.chat_json.side_effect = respond
    observations, hypotheses = asyncio.run(StaticAnalysisAgent(model).analyze(static, graph, training=True))
    assert graph.get_supporting_observations(hypotheses[0].id) == observations
    assert observations[0].metadata == {"evidence_type": "architecture", "raw_data": "x64"}
    assert all(path in prompts[0] for path in PROTOCOL_FIELDS.values())
    for assumption in ("qemu", "hvf", "arm64", "ubuntu", "private-marker"):
        assert assumption not in " ".join(prompts).lower()


@pytest.mark.parametrize("infrastructure,system,role", [
    (True, None, "infrastructure"), (False, None, "analysis"), (False, "Analyst", "Analyst"),
])
def test_codex_transport_preserves_caller_constraints_and_audit(monkeypatch, infrastructure, system, role):
    response = b'{"reviewed":true}\n'
    process = AsyncMock(returncode=0)
    process.communicate.return_value = (None, b"")

    async def spawn(*args, **kwargs):
        assert args[args.index("--sandbox") + 1] == "read-only"
        assert "VT_API_KEY" not in kwargs["env"]
        Path(args[args.index("-o") + 1]).write_bytes(response)
        return process

    monkeypatch.setenv("VT_API_KEY", "private-marker")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    client = CodexClient()
    request = "Use only example_local resources." if infrastructure else "Review the supplied facts."
    messages = [{"role": "user", "content": request}]
    if system:
        messages.insert(0, {"role": "system", "content": system})
    result = asyncio.run(client.chat_json(messages, infrastructure=infrastructure))
    assert result == {"reviewed": True}
    raw, = process.communicate.await_args.args
    prompt = raw.decode()
    assert prompt.endswith(request)
    assert "qemu" not in prompt.lower() and "terraform_data" not in prompt
    assert "Do not use tools" in prompt
    assert ("arbitrary commands" if infrastructure else "attack instructions") in prompt
    assert client.receipts == [{"role": role, "request_sha256": hashlib.sha256(raw).hexdigest(),
                                "response_sha256": hashlib.sha256(response).hexdigest()}]
