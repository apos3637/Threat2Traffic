"""Check the public CLI and configuration without a model, network or VM."""

import sys
import tomllib

import pytest

from Task2 import cli
from Task2.iac import analysis
from Task2.iac.artifacts import ROOT, write_json
from Task2.platforms.qemu import Adapter


def test_version_matches_project_and_lock(monkeypatch, capsys):
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    package, = [p for p in lock["package"] if p["name"] == project["name"]]
    assert package["version"] == project["version"]
    monkeypatch.setattr(sys, "argv", ["cli", "--version"])
    with pytest.raises(SystemExit) as result:
        cli.cli_main()
    assert result.value.code == 0
    assert capsys.readouterr().out.strip() == f"Threat2Traffic {project['version']}"


def test_local_report_and_profile(tmp_path, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("The local report baseline must not call VT or a model")

    monkeypatch.setattr(analysis, "fetch_report", unexpected)
    monkeypatch.setattr(analysis, "analyze", unexpected)
    report = tmp_path / "report.json"
    write_json(report, {
        "file_report": {"data": {"id": "0" * 64, "attributes": {"magic": "ELF aarch64 GNU/Linux"}}},
        "behaviors": {"data": [
            {"attributes": {"dns_lookups": [{}]}},
            {"attributes": {"ip_traffic": [{"transport_layer_protocol": "TCP"}]}},
        ]},
    })
    facts = analysis.prepare(tmp_path, report_path=report, backend="report")
    adapter = Adapter()
    profile = adapter.load_profile(ROOT / "Task2/profiles/qemu.yaml")
    inputs = adapter.build_inputs(profile, facts)
    assert inputs["protocols"] == ["dns", "tcp"]
    assert inputs["observations"] == {"dns": 1, "tcp": 1}
    assert not facts.conclusions and not (tmp_path / "graph.json").exists()
    assert len(inputs["evidence"]["reports"]) == 2
