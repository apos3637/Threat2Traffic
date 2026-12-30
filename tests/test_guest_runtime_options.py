"""Exercise the guest's actual clients and listeners on IPv4 loopback only."""

import contextlib
import hashlib
import json
from pathlib import Path

import pytest

from Task2.qemu_lab import probe
from Task2.qemu_lab.software import WHEELS


@pytest.fixture
def run_local(monkeypatch, capsys):
    # Replace Linux guest provisioning only. Port zero lets the OS assign a
    # private test port to each listener, including simultaneous listeners.
    monkeypatch.setattr(probe, "install", lambda packages: None)
    monkeypatch.setattr(probe, "setup", lambda slot: (f"lab{slot}", "127.0.0.1"))
    monkeypatch.setattr(probe, "peer_namespace", contextlib.nullcontext)
    monkeypatch.setattr(probe.subprocess, "check_output", lambda cmd: b"")

    def run(*services):
        graph = {"vm": {"kind": "machine", "scratch_mib": 0}}
        for i, svc in enumerate(services):
            slot = svc.get("link", 0)
            graph[f"link{slot}"] = {"kind": "link", "slot": slot}
            graph[f"svc{i}"] = {"kind": "service", "link": slot, "port": 0, "requests": 1, **svc}
        probe.run(graph)
        lines = capsys.readouterr().out.splitlines()
        assert lines.pop() == "LAB_COMPLETED"
        return [json.loads(line.removeprefix("LAB_EVENT ")) for line in lines]

    return run


@pytest.mark.parametrize("protocol,runtime", [
    ("dns", "python3"), ("dns", "dnslib"), ("dns", "dnspython"),
    ("http", "python3"), ("http", "h11"), ("tcp", "python3"), ("udp", "python3"),
])
def test_guest_exchange_and_legacy_events(run_local, monkeypatch, protocol, runtime):
    if runtime in WHEELS:
        location, digest = WHEELS[runtime]
        wheel = Path(__file__).resolve().parents[1] / ".tools" / Path(location).name
        if wheel.is_file():
            assert hashlib.sha256(wheel.read_bytes()).hexdigest() == digest
            monkeypatch.syspath_prepend(str(wheel))
        else:
            pytest.importorskip("dns" if runtime == "dnspython" else runtime)
    listening, verified = run_local({"protocol": protocol, "runtime": runtime, "requests": 2})
    port = listening["port"]
    assert port > 1024
    assert listening == {"event": "listening", "protocol": protocol, "peer": "127.0.0.1",
                         "port": port, "link": 0, "runtime": runtime}
    assert verified == {"event": "verified", "protocol": protocol, "requests": 2}


def test_repeated_protocol_identifies_each_listener_and_result(run_local):
    first = {"id": "left", "protocol": "http", "runtime": "python3", "link": 0}
    second = {**first, "id": "right", "link": 1, "requests": 2}
    left, right, one, two = run_local(first, second)
    assert left["port"] != right["port"]
    assert left == {"event": "listening", **first, "peer": "127.0.0.1", "port": left["port"]}
    assert right == {**left, "link": 1, "id": "right", "port": right["port"]}
    assert one == {"event": "verified", "protocol": "http", "id": "left", "requests": 1}
    assert two == {**one, "id": "right", "requests": 2}
    with pytest.raises(ValueError, match="Duplicate protocol"):
        run_local(first, {**second, "link": 0})


@pytest.mark.parametrize("protocol,runtime", [
    ("dns", "unknown"), ("http", "dnslib"), ("tcp", "h11"), ("udp", "dnspython"), ("other", "python3"),
])
def test_reject_invalid_runtime_before_socket_use(protocol, runtime):
    with pytest.raises(ValueError, match="runtime"):
        probe.bind_service({"protocol": protocol, "runtime": runtime}, {})
    with pytest.raises(ValueError, match="runtime"):
        probe.exchange(protocol, None, runtime)


@pytest.mark.parametrize("runtime", ["python3", "h11"])
@pytest.mark.parametrize("path,host", [("/", "lab.test"), ("/health", "other.test")])
def test_http_only_serves_the_lab_health_check(run_local, monkeypatch, runtime, path, host):
    request = probe.http.client.HTTPConnection.request

    def other_request(conn, method, url, *, headers):
        assert (method, url, headers) == ("GET", "/health", {"Host": "lab.test"})
        request(conn, method, path, headers={"Host": host})

    monkeypatch.setattr(probe.http.client.HTTPConnection, "request", other_request)
    with pytest.raises(ConnectionResetError):
        run_local({"protocol": "http", "runtime": runtime})


def test_builtin_dns_accepts_only_one_lab_test_in_a_question():
    query = bytes.fromhex("abcd 0100 0001 0000 0000 0000 036c6162 0474657374 00 0001 0001")
    expected = bytes.fromhex("abcd 8500 0001 0001 0000 0000 036c6162 0474657374 00 0001 0001"
                             " c00c 0001 0001 0000003c 0004 7f000001")
    assert probe.dns_response(query, "127.0.0.1", "python3") == expected
    for bad in (query.replace(b"lab", b"bad"), query[:-4] + b"\x00\x1c\x00\x01", query[:-1],
                query[:-1] + b"\x03", query + b"\x00", expected):
        with pytest.raises(ValueError, match="DNS question"):
            probe.dns_response(bad, "127.0.0.1", "python3")
    with pytest.raises(ValueError, match="runtime"):
        probe.dns_response(query, "127.0.0.1", "unknown")


@pytest.mark.parametrize("index", [0, -1])
def test_builtin_dns_rejects_mismatched_transaction_or_address(run_local, monkeypatch, index):
    respond = probe.dns_response

    def incorrect_response(*args):
        reply = bytearray(respond(*args))
        reply[index] ^= 1
        return reply

    monkeypatch.setattr(probe, "dns_response", incorrect_response)
    with pytest.raises(RuntimeError, match="Unexpected service response"):
        run_local({"protocol": "dns", "runtime": "python3"})
