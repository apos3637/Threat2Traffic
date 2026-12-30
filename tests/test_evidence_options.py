"""Offline verification of model-selected services, without starting a guest."""

import json
from pathlib import Path

import pytest

from Task2.qemu_lab import evidence
from test_lab_evidence import GET, OK, packet


@pytest.fixture
def dns_lab(tmp_path, monkeypatch):
    first = {"id": "resolver_a", "runtime": "dnslib", "protocol": "dns", "port": 1024, "requests": 1}
    second = {"id": "resolver_b", "runtime": "dnspython", "protocol": "dns", "port": 32767, "requests": 2}
    design = {"software": ["python3", "iproute2", "dnslib", "dnspython"], "scratch_mib": 0,
              "segments": [["resolver_a"], ["resolver_b"]], "services": [second, first]}
    events = [{"event": "package", "name": name, "source": "image", "version": "1.0"}
              for name in ("python3", "iproute2")]
    events.extend({"event": "package", "name": name, "source": "offline-wheel", "version": version}
                  for name, version in (("dnslib", "0.9.26"), ("dnspython", "2.8.0")))
    captures = {"traffic.pcap": []}
    for slot, svc in enumerate((first, second)):
        client, peer = evidence.addresses(slot)
        events.append({"event": "link", "slot": slot, "namespace": f"lab{slot}", "client": client, "peer": peer})
        events.append({"event": "listening", "id": svc["id"], "protocol": "dns", "peer": peer,
                       "link": slot, "port": svc["port"], "runtime": svc["runtime"]})
        events.append({"event": "verified", "id": svc["id"], "protocol": "dns", "requests": svc["requests"]})
        rows = captures[f"link-{slot}.pcap"] = []
        for stream in range(svc["requests"]):
            for outgoing in (True, False):
                row = packet("dns", outgoing, b"query" if outgoing else b"answer", slot=slot, stream=stream)
                row["udp.dstport" if outgoing else "udp.srcport"] = str(svc["port"])
                row.update({"frame.number": str(len(rows) + 1), "frame.cap_len": row["frame.len"],
                            "frame.time_epoch": str(slot), "@frame": f"{slot:02x}:{len(rows):02x}"})
                rows.append(row)
                captures["traffic.pcap"].append(dict(row))

    def tshark(cmd, **kwargs):
        name = Path(cmd[cmd.index("-r") + 1]).name
        if name == "traffic.pcap":
            assert "-d" not in cmd
        else:
            port = {"link-0.pcap": 1024, "link-1.pcap": 32767}[name]
            assert cmd.count("-d") == 1 and cmd[cmd.index("-d") + 1] == f"udp.port=={port},dns"
        return "\n".join("\t".join(row[field] for field in evidence.FIELDS) for row in captures[name])

    monkeypatch.setattr(evidence.subprocess, "check_output", tshark)

    def verify():
        log = "".join("LAB_EVENT " + json.dumps(e) + "\n" for e in events)
        (tmp_path / "serial.log").write_text(log + "LAB_COMPLETED\nPower down\n")
        return evidence.verify_capture(tmp_path, design)

    return verify, events, captures, design


def test_dns_decode_and_counts_are_scoped_to_segment(dns_lab, tmp_path):
    verify, events, _, _ = dns_lab
    assert verify() == {"probe_packets": {"dns": 6}, "probe_frames": 6,
                        "background_frames": 0, "total_frames": 6}
    guest = json.loads((tmp_path / "guest.json").read_text())
    assert guest["events"] == events
    assert [link["frames"] for link in guest["links"]] == [{"dns": [1, 2]}, {"dns": [1, 2, 3, 4]}]


@pytest.mark.parametrize("event,field,value", [
    ("listening", "runtime", "dnspython"), ("listening", "id", "resolver_b"),
    ("verified", "id", "resolver_b"), ("verified", "requests", True),
])
def test_event_must_identify_the_right_service(dns_lab, event, field, value):
    verify, events, _, _ = dns_lab
    next(e for e in events if e["event"] == event)[field] = value
    with pytest.raises(ValueError, match="incorrect guest event"):
        verify()


def test_repeated_service_cannot_mask_a_missing_service(dns_lab):
    verify, _, _, design = dns_lab
    design["segments"][1] = ["resolver_a"]
    with pytest.raises(ValueError, match="exactly one segment"):
        verify()


def test_protocol_must_be_unique_on_each_segment(dns_lab):
    _, _, _, design = dns_lab
    with pytest.raises(ValueError, match="Duplicate protocol"):
        evidence.inspect_link(Path("link-0.pcap"), 0, design["services"])


@pytest.mark.parametrize("port", [1023, 32768, "15353"])
def test_only_approved_dns_ports_reach_tshark(monkeypatch, port):
    monkeypatch.setattr(evidence.subprocess, "check_output", lambda *a, **kw: pytest.fail("unexpected tshark call"))
    with pytest.raises(ValueError, match="DNS port"):
        list(evidence.frames(Path("link-0.pcap"), dns_port=port))


@pytest.mark.parametrize("field,value", [
    ("dns.a", "192.0.2.2"), ("dns.id", "0x0012"), ("udp.srcport", "1024"),
])
def test_nonstandard_dns_reply_must_match_its_segment(dns_lab, field, value):
    verify, _, captures, _ = dns_lab
    captures["link-1.pcap"][1][field] = value
    with pytest.raises(ValueError, match="DNS|Unmatched|port"):
        verify()


@pytest.mark.parametrize("protocol,port,request_data,reply,bad_request", [
    ("http", 8181, GET, OK, GET.replace(b"/health", b"/other")),
    ("tcp", 14001, b"lab-tcp", b"ok", b"lab-udp"),
    ("udp", 14002, b"lab-udp", b"ok", b"lab-tcp"),
])
def test_custom_ports_still_require_fixed_messages(monkeypatch, protocol, port, request_data, reply, bad_request):
    transport = "udp" if protocol == "udp" else "tcp"
    rows = [packet(protocol, True, request_data), packet(protocol, False, reply)]
    rows[0][transport + ".dstport"] = rows[1][transport + ".srcport"] = str(port)
    monkeypatch.setattr(evidence, "frames", lambda path: iter(rows))
    services = [{"id": "check", "protocol": protocol, "port": port, "requests": 1}]
    path = Path("link-0.pcap")
    assert evidence.inspect_link(path, 0, services)["packets"] == {protocol: 2}
    rows[0][transport + ".payload"] = bad_request.hex()
    with pytest.raises(ValueError, match=protocol.upper()):
        evidence.inspect_link(path, 0, services)
