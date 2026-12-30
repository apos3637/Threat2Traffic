"""Cross-check the guest's bounded service tests against both sets of captures."""

import json
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from .contract import require, runtime_for
from .planning import supports_port
from .software import WHEELS
from Task2.iac.artifacts import same_json, write_json

FIELDS = ("frame.number frame.time_epoch frame.len frame.cap_len @frame ip.src ip.dst "
          "tcp.srcport tcp.dstport tcp.stream tcp.seq tcp.payload udp.srcport udp.dstport udp.payload "
          "dns.id dns.flags.response dns.flags.rcode dns.count.queries dns.count.answers "
          "dns.qry.name dns.qry.type dns.resp.name dns.a arp.opcode icmpv6.type").split()


def frames(path, *, dns_port=53):
    cmd = ["tshark", "-n", "-r", str(path), "-o", "tcp.relative_sequence_numbers:TRUE",
           "-T", "fields", "-E", "occurrence=f"]
    if dns_port != 53:
        require(supports_port("dns", dns_port), "Invalid lab DNS port")
        cmd.extend(["-d", f"udp.port=={dns_port},dns"])
    for name in FIELDS:
        cmd.extend(["-e", name])
    for line in subprocess.check_output(cmd, text=True, timeout=20).splitlines():
        row = dict(zip(FIELDS, line.split("\t"), strict=True))
        require(row["@frame"] and row["frame.cap_len"] == row["frame.len"], "Truncated capture")
        yield row


def frame_key(row):
    # Frame and stream numbers change when mergecap interleaves the links.
    return row["frame.time_epoch"], row["frame.len"], row["@frame"]


def addresses(slot):
    return f"192.0.2.{slot*4+1}", f"192.0.2.{slot*4+2}"


def check_stream(protocol, request, response):
    if protocol == "tcp":
        require(request == b"lab-tcp" and response == b"ok", "Incorrect TCP exchange")
        return
    headers, end, body = request.partition(b"\r\n\r\n")
    reply, _, content = response.partition(b"\r\n\r\n")
    require(headers.startswith(b"GET /health HTTP/1.1\r\n") and end and not body
            and b"host: lab.test" in headers.lower().split(b"\r\n")
            and reply.startswith(b"HTTP/1.1 200 ") and content == b"ok"
            and b"content-length: 2" in reply.lower().split(b"\r\n"), "Incorrect HTTP exchange")


def check_dns(row, outgoing, peer):
    flags = ("0", "false") if outgoing else ("1", "true")
    require(row["dns.id"] and row["dns.flags.response"].lower() in flags
            and row["dns.count.queries"] == "1" and row["dns.qry.type"] == "1"
            and row["dns.qry.name"] == "lab.test"
            and row["dns.count.answers"] == ("0" if outgoing else "1")
            and (outgoing or (row["dns.flags.rcode"] == "0" and row["dns.resp.name"] == "lab.test"
                              and row["dns.a"] == peer)), "Incorrect lab DNS transaction")


def inspect_link(path, slot, services, *, captured=None):
    client, peer = addresses(slot)
    require(len({s["protocol"] for s in services}) == len(services), "Duplicate protocol on lab segment")
    dns_port = next((s["port"] for s in services if s["protocol"] == "dns"), 53)
    rows = frames(path) if dns_port == 53 else frames(path, dns_port=dns_port)
    background = Counter()
    frames_by_protocol = defaultdict(list)
    totals, exchanges = Counter(), Counter()
    streams = defaultdict(lambda: (bytearray(), bytearray()))
    pending = {}
    for row in rows:
        if captured is not None:
            captured[frame_key(row)] += 1
        if row["arp.opcode"] or row["icmpv6.type"]:
            background["arp" if row["arp.opcode"] else "icmpv6"] += 1
            continue
        require({row["ip.src"], row["ip.dst"]} == {client, peer}, "Unexpected address on lab segment")
        outgoing = row["ip.src"] == client
        proto = "tcp" if row["tcp.stream"] else "udp"
        port = row[proto + (".dstport" if outgoing else ".srcport")]
        client_port = row[proto + (".srcport" if outgoing else ".dstport")]
        matches = [s for s in services if str(s["port"]) == port
                   and (s["protocol"] in ("http", "tcp")) == (proto == "tcp")]
        require(client_port and len(matches) == 1, "Unexpected transport or service port")
        p = matches[0]["protocol"]
        frames_by_protocol[p].append(int(row["frame.number"]))
        totals[p] += int(row["frame.len"])
        data = bytes.fromhex(row[proto + ".payload"].replace(":", ""))
        if proto == "tcp":
            request, response = streams[p, client_port, row["tcp.stream"]]
            if data:
                buf = request if outgoing else response
                require(int(row["tcp.seq"]) == len(buf) + 1 and not (outgoing and response),
                        "Out-of-order TCP payload")
                buf.extend(data)
            continue
        if p == "dns":
            check_dns(row, outgoing, peer)
        else:
            require(data == (b"lab-udp" if outgoing else b"ok"), "Incorrect UDP payload")
        # Each datagram socket makes one exchange. A later socket may reuse its port.
        key = (p, client_port)
        transaction = row["dns.id"] if p == "dns" else ""
        if outgoing:
            require(key not in pending, "Duplicate datagram request")
            pending[key] = transaction
        else:
            require(pending.pop(key, None) == transaction, "Unmatched datagram response")
            exchanges[p] += 1
    require(not pending, "Missing datagram response")
    for (p, _, _), (request, response) in streams.items():
        check_stream(p, request, response)
        exchanges[p] += 1
    for svc in services:
        p, n = svc["protocol"], svc["requests"]
        require(exchanges[p] == n, f"Expected {n} bidirectional {p} test exchanges in {path.name}")
    return {"file": path.name, "slot": slot, "client": client, "peer": peer,
            "packets": {p: len(ids) for p, ids in frames_by_protocol.items()},
            "bytes": dict(totals), "background": dict(background), "frames": dict(frames_by_protocol)}


def segment_services(design):
    # Legacy designs use the protocol itself as the service key.
    by_id = {s.get("id", s["protocol"]): s for s in design["services"]}
    assigned = [key for segment in design["segments"] for key in segment]
    require(len(by_id) == len(design["services"]) and sorted(assigned) == sorted(by_id),
            "Each service must belong to exactly one segment")
    for segment in design["segments"]:
        yield [by_id[key] for key in segment]


def guest_events(path, design):
    log, completed, shutdown = path.read_text(errors="replace").partition("LAB_COMPLETED")
    require(completed and "Power down" in shutdown and "LAB_EVENT " not in shutdown, "Incomplete guest run")
    events = [json.loads(line.split("LAB_EVENT ", 1)[1]) for line in log.splitlines() if "LAB_EVENT " in line]
    packages = [e for e in events if e["event"] == "package"]
    require(Counter(p.get("name") for p in packages) == Counter(design["software"]),
            "Guest package inventory differs from requirements")
    for package in packages:
        name, version = package["name"], package.get("version")
        wheel = WHEELS.get(name)
        require(isinstance(version, str) and version.strip()
                and package.get("source") == ("offline-wheel" if wheel else "image")
                and (not wheel or version == Path(wheel[0]).name.split("-")[1]),
                f"Unexpected source or version for {name}")
    expected = []
    if design["scratch_mib"]:
        expected.append({"event": "scratch", "mib": design["scratch_mib"]})
    for slot, services in enumerate(segment_services(design)):
        client, peer = addresses(slot)
        expected.append({"event": "link", "slot": slot, "namespace": f"lab{slot}", "client": client, "peer": peer})
        for svc in services:
            p = svc["protocol"]
            identity = {"id": svc["id"]} if "id" in svc else {}
            runtime = svc.get("runtime") if identity else runtime_for(p, design["software"])
            require(runtime in design["software"], "Missing service runtime in guest inventory")
            expected.append({"event": "listening", **identity, "protocol": p, "peer": peer, "port": svc["port"],
                             "link": slot, "runtime": runtime})
            expected.append({"event": "verified", **identity, "protocol": p, "requests": svc["requests"]})
    require(len(events) == len(packages) + len(expected), "Unexpected guest event count")
    for event in expected:
        require(any(same_json(event, e) for e in events), f"Missing or incorrect guest event: {event}")
    return events


def verify_capture(folder: Path, design: dict) -> dict:
    events = guest_events(folder / "serial.log", design)
    links, counts, captured = [], Counter(), Counter()
    for slot, services in enumerate(segment_services(design)):
        link = inspect_link(folder / f"link-{slot}.pcap", slot, services, captured=captured)
        links.append(link)
        counts.update(link["packets"])
    merged = Counter(frame_key(row) for row in frames(folder / "traffic.pcap"))
    require(merged == captured, "Merged capture differs from per-link frames")
    background = sum(sum(link["background"].values()) for link in links)
    write_json(folder / "guest.json", {"events": events, "links": links, "powered_off": True})
    return {"probe_packets": dict(counts), "probe_frames": counts.total(),
            "background_frames": background, "total_frames": merged.total()}
