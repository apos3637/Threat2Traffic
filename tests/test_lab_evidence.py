"""Offline captures at the tshark fields boundary. No VM or external files."""

import json
from pathlib import Path

import pytest

from Task2.qemu_lab import evidence

PORTS = {"dns": 53, "udp": 9031, "http": 80, "tcp": 9031}
GET = b"GET /health HTTP/1.1\r\nHost: lab.test\r\n\r\n"
OK = b"HTTP/1.1 200 \r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"


def packet(protocol, outgoing, payload, *, slot=0, stream=0, seq=1):
    proto = "tcp" if protocol in ("http", "tcp") else "udp"
    client, peer = evidence.addresses(slot)
    ports = (str(50000 + stream), str(PORTS[protocol]))
    row = dict.fromkeys(evidence.FIELDS, "")
    row["ip.src"], row["ip.dst"] = (client, peer) if outgoing else (peer, client)
    row[proto + ".srcport"], row[proto + ".dstport"] = ports if outgoing else ports[::-1]
    row[proto + ".payload"] = payload.hex()
    if proto == "tcp":
        row.update({"tcp.stream": str(stream), "tcp.seq": str(seq)})
    if protocol == "dns":
        row.update({"dns.id": "0x0123", "dns.qry.name": "lab.test", "dns.qry.type": "1",
                    "dns.count.queries": "1", "dns.count.answers": "0" if outgoing else "1",
                    "dns.flags.response": str(not outgoing)})
        if not outgoing:
            row.update({"dns.a": peer, "dns.resp.name": "lab.test", "dns.flags.rcode": "0"})
    row.update({"frame.number": "1", "frame.len": "80"})
    return row


@pytest.mark.parametrize("protocol,request_data,reply", [
    ("tcp", b"lab-tcp", b"ok"), ("http", GET, OK), ("udp", b"lab-udp", b"ok"),
])
def test_each_exchange_needs_its_own_response(monkeypatch, protocol, request_data, reply):
    rows = [packet(protocol, outgoing, payload, stream=i)
            for i in range(2) for outgoing, payload in ((True, request_data), (False, reply))]
    monkeypatch.setattr(evidence, "frames", lambda path: iter(rows))
    services = [{"protocol": protocol, "port": PORTS[protocol], "requests": 2}]
    path = Path("link-0.pcap")
    assert evidence.inspect_link(path, 0, services)["packets"] == {protocol: 4}
    # The aggregate still has two requests and two replies.
    rows[1] = rows[3].copy()
    with pytest.raises(ValueError):
        evidence.inspect_link(path, 0, services)


def test_http_reassembles_one_stream_and_checks_body(monkeypatch):
    rows = [packet("http", True, GET[:8]), packet("http", True, GET[8:], seq=9),
            packet("http", False, OK[:-2]), packet("http", False, b"ok", seq=len(OK) - 1)]
    monkeypatch.setattr(evidence, "frames", lambda path: iter(rows))
    services = [{"protocol": "http", "port": 80, "requests": 1}]
    evidence.inspect_link(Path("link-0.pcap"), 0, services)
    rows[-1]["tcp.payload"] = b"no".hex()
    with pytest.raises(ValueError, match="HTTP"):
        evidence.inspect_link(Path("link-0.pcap"), 0, services)


@pytest.mark.parametrize("field,value", [
    ("dns.id", "0x0124"), ("dns.qry.name", "other.test"), ("dns.resp.name", "other.test"),
    ("dns.a", "192.0.2.6"), ("dns.flags.rcode", "3"), ("udp.dstport", "50001"),
])
def test_bad_dns_response(monkeypatch, field, value):
    rows = [packet("dns", True, b"query"), packet("dns", False, b"answer")]
    rows[1][field] = value
    monkeypatch.setattr(evidence, "frames", lambda path: iter(rows))
    with pytest.raises(ValueError, match="DNS|Unmatched"):
        evidence.inspect_link(Path("link-0.pcap"), 0, [{"protocol": "dns", "port": 53, "requests": 1}])


@pytest.fixture
def lab(tmp_path, monkeypatch):
    design = {"software": ["python3", "iproute2", "dnspython"], "scratch_mib": 0,
              "segments": [["udp"], ["dns"]],
              "services": [{"protocol": p, "port": PORTS[p], "requests": 1} for p in ("dns", "udp")]}
    events = [{"event": "package", "name": name, "source": "image", "version": "1.0"}
              for name in ("python3", "iproute2")]
    events.append({"event": "package", "name": "dnspython", "source": "offline-wheel", "version": "2.8.0"})
    captures = {}
    for slot, p in enumerate(("udp", "dns")):
        client, peer = evidence.addresses(slot)
        events.append({"event": "link", "slot": slot, "namespace": f"lab{slot}", "client": client, "peer": peer})
        events.append({"event": "listening", "protocol": p, "peer": peer, "link": slot, "port": PORTS[p],
                       "runtime": "dnspython" if p == "dns" else "python3"})
        events.append({"event": "verified", "protocol": p, "requests": 1})
        rows = [packet(p, True, b"lab-udp", slot=slot), packet(p, False, b"ok", slot=slot)]
        for index, row in enumerate(rows, 1):
            row.update({"frame.number": str(index), "frame.time_epoch": str(2 * slot + index),
                        "@frame": f"{slot:02x}:{index:02x}"})
        captures[f"link-{slot}.pcap"] = rows
    merged = [row.copy() for rows in captures.values() for row in rows]
    for index, row in enumerate(merged, 1):
        row["frame.number"] = str(index)
    captures["traffic.pcap"] = merged
    monkeypatch.setattr(evidence, "frames", lambda path: iter(captures[path.name]))

    def verify():
        log = "".join("cloud-init: LAB_EVENT " + json.dumps(e) + "\n" for e in events)
        (tmp_path / "serial.log").write_text(log + "LAB_COMPLETED\nPower down\n")
        return evidence.verify_capture(tmp_path, design)

    return verify, events, merged


def test_two_links_and_dns_runtime(lab, tmp_path):
    verify, events, _ = lab
    assert verify() == {"probe_packets": {"udp": 2, "dns": 2}, "probe_frames": 4,
                        "background_frames": 0, "total_frames": 4}
    guest = json.loads((tmp_path / "guest.json").read_text())
    assert guest["events"] == events
    assert guest["links"][1]["frames"] == {"dns": [1, 2]}


def test_same_size_merged_capture_substitution(lab, tmp_path):
    verify, _, merged = lab
    merged[-1]["@frame"] = merged[0]["@frame"]
    with pytest.raises(ValueError, match="Merged"):
        verify()
    assert not (tmp_path / "guest.json").exists()


@pytest.mark.parametrize("index,change", [
    (0, {"source": "offline-wheel"}), (2, {"version": "2.7.0"}), (-2, {"runtime": "dnslib"}),
    (-2, {"link": 0}), (-1, {"requests": 2}),
])
def test_incorrect_inventory_and_listener(lab, index, change):
    verify, events, _ = lab
    events[index].update(change)
    with pytest.raises(ValueError):
        verify()


def test_duplicate_listener(lab):
    verify, events, _ = lab
    events.append(events[-2])
    with pytest.raises(ValueError, match="event count"):
        verify()
