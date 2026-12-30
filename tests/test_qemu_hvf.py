import json
import plistlib
import sys
from pathlib import Path

import pytest
import yaml

from Task2 import cli
from Task2.validators import qemu_hvf as hvf


@pytest.fixture
def profile(tmp_path, monkeypatch):
    host = {"hvf": True, "logical_cpus": 10, "memory_mb": 65536,
            "accelerators": ["hvf", "tcg"], "netdevs": ["user", "hubport"]}
    monkeypatch.setattr(hvf, "inspect_host", lambda: host)
    disk = tmp_path / "test disk.qcow2"
    disk.touch()

    def query(*args):
        assert args == ("qemu-img", "info", "--output=json", str(disk.resolve()))
        return json.dumps({"format": "qcow2", "virtual-size": 128 * 2**30})

    monkeypatch.setattr(hvf, "_query", query)
    path = tmp_path / "machine.yaml"
    data = yaml.safe_load(Path("Task2/profiles/qemu.yaml").read_text())
    data["image"] = disk.name

    def write(**overrides):
        path.write_text(yaml.safe_dump({**data, **overrides}))
        return path

    return write, host


def test_check_relative_disk_and_spec(profile):
    write, _ = profile
    spec = cli.load_spec_from_file(Path("tests/fixtures/linux-arm64.spec.json"))
    result = hvf.check_profile(write(architecture="aarch64"), spec, require_offline=True)
    assert result["valid"] and not result["warnings"]
    assert result["image"]["virtual_bytes"] == 128 * 2**30
    assert result["profile"]["architecture"] == "arm64"


@pytest.mark.parametrize("change", [
    {"vcpus": True}, {"memory_mb": -10}, {"architecture": "x64"}, {"cpu": "default"},
    {"accelerator": "tcg"}, {"image_format": "iso"}, {"network": {"mode": "bridged"}},
    {"network": {"mode": "user", "isolate_from_host": "false"}},
])
def test_invalid_profile(profile, change):
    write, _ = profile
    with pytest.raises(ValueError):
        hvf.check_profile(write(**change))


def test_capacity_and_backend_mismatches(profile):
    write, host = profile
    host.update(accelerators=["tcg"], netdevs=[])
    result = hvf.check_profile(write(vcpus=12, memory_mb=99999, image_format="raw", disk_gib=1,
                                      network={"mode": "user"}), require_offline=True)
    assert not result["valid"]
    for clue in ("HVF", "vCPUs", "MiB", "raw", "GiB", "backend", "--require-offline"):
        assert any(clue in error for error in result["errors"])
    assert "isolation" in result["warnings"][0]


def test_utm_drift_and_port_mapping(tmp_path, profile):
    write, _ = profile
    bundle = tmp_path / "Ubuntu ARM64.utm"
    bundle.mkdir()
    data = {
        "Backend": "QEMU", "QEMU": {"Hypervisor": True},
        "System": {"Architecture": "aarch64", "Target": "virt", "CPU": "default",
                   "CPUCount": 6, "MemorySize": 12288},
        "Drive": [{"ImageName": "test disk.qcow2", "ImageType": "Disk"}],
        "Network": [{"Mode": "Emulated", "IsolateFromHost": False,
                     "PortForward": [{"Protocol": "TCP", "HostAddress": "127.0.0.1",
                                      "HostPort": 2222, "GuestPort": 22}]}],
    }
    path = write(utm_bundle=bundle.name, cpu="default", network={
        "mode": "user", "forwards": [{"protocol": "tcp", "host_address": "127.0.0.1",
                                      "host_port": 2222, "guest_port": 22}],
    })
    conf = hvf.QemuProfile.load(path)
    plist = bundle / "config.plist"
    plist.write_bytes(plistlib.dumps(data))
    assert hvf.check_utm(bundle, conf) == []
    data["Network"][0]["PortForward"][0]["HostPort"] = 4321
    data["System"]["CPUCount"] = 2
    data["QEMU"]["Hypervisor"] = False
    plist.write_bytes(plistlib.dumps(data))
    errors = hvf.check_utm(bundle, conf)
    assert len(errors) == 3
    assert any("network" in e for e in errors)
    assert any("vcpus" in e for e in errors)


@pytest.mark.parametrize("port", [0, -1, True, 65536, "22"])
def test_forward_rejects_invalid_port(port):
    with pytest.raises(ValueError):
        hvf.Forward("tcp", "127.0.0.1", port, 22)


def test_requirements(profile):
    write, _ = profile
    spec = cli.load_spec_from_file(Path("tests/fixtures/linux-arm64.spec.json"))
    spec.os_requirements.architecture = hvf.Architecture.X64
    spec.hardware_profile.min_memory_mb = 20000
    spec.hardware_profile.min_disk_mb = 131073
    spec.network_constraints.requires_internet = True
    errors = hvf.check_profile(write(), spec)["errors"]
    assert len(errors) == 4


def test_cli_bad_file_is_json(profile, capsys, monkeypatch):
    write, _ = profile
    monkeypatch.setattr(sys, "argv", ["cli", "qemu-check", "--json", "--profile",
                                      str(write(image="not-there.qcow2"))])
    with pytest.raises(SystemExit) as exit:
        cli.cli_main()
    result = json.loads(capsys.readouterr().out)
    assert exit.value.code == 1 and not result["valid"]
    assert "not-there.qcow2" in result["errors"][0]
