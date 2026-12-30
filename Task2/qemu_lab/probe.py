"""Offline Ubuntu guest bootstrap and bounded service checks. No host-side imports."""

import contextlib
import http.client
import importlib
import importlib.metadata
import json
import os
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

LAB = Path("/opt/lab")
RUNTIMES = {
    "dns": ("python3", "dnspython", "dnslib"),
    "http": ("python3", "h11"),
    "tcp": ("python3",),
    "udp": ("python3",),
}

# Only the two-byte transaction ID varies in our single-question IN/A query.
DNS_QUESTION = b"\x03lab\x04test\x00" + struct.pack("!HH", 1, 1)
DNS_QUERY = struct.pack("!5H", 0x0100, 1, 0, 0, 0) + DNS_QUESTION
# Authoritative response, one answer pointing to the question at offset 12.
DNS_ANSWER = (struct.pack("!5H", 0x8500, 1, 1, 0, 0) + DNS_QUESTION
              + struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4))


def check_runtime(protocol, runtime):
    if runtime not in RUNTIMES.get(protocol, ()):
        raise ValueError("Unsupported service protocol or runtime")


def record(event, **values):
    print("LAB_EVENT", json.dumps({"event": event, **values}, separators=(",", ":")), flush=True)


def record_service(event, svc, **values):
    if "id" in svc:
        values["id"] = svc["id"]
    record(event, protocol=svc["protocol"], **values)


def install(packages):
    target = LAB / "python"
    target.mkdir()
    sys.path.insert(0, str(target))
    for name in sorted(packages):
        if name in ("python3", "iproute2"):
            version = subprocess.check_output(
                ["dpkg-query", "-W", "-f=${Version}", name], text=True).strip()
            source = "image"
        else:
            # Cloud-init carries only pinned wheels verified by the host.
            wheel, = LAB.glob(f"{name}-*.whl")
            with zipfile.ZipFile(wheel) as archive:
                archive.extractall(target)
            importlib.invalidate_caches()
            module = importlib.import_module("dns" if name == "dnspython" else name)
            if not Path(module.__file__).is_relative_to(target):
                raise RuntimeError("Expected a locally staged module")
            version = importlib.metadata.version(name)
            source = "offline-wheel"
        record("package", name=name, source=source, version=version)


def storage(size):
    if not size:
        return
    path = LAB / "scratch"
    path.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", f"size={size}m,noexec,nosuid,nodev",
                    "tmpfs", str(path)], check=True)
    file = path / "test"
    file.write_bytes(b"lab")
    if file.read_bytes() != b"lab":
        raise RuntimeError("Temporary storage check failed")
    file.unlink()
    stats = os.statvfs(path)
    record("scratch", mib=stats.f_blocks * stats.f_frsize // (1 << 20))


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def setup(slot):
    cards = {p.read_text().strip(): p.parent.name for p in Path("/sys/class/net").glob("*/address")}
    client = cards[f"52:54:00:70:{slot:02x}:01"]
    peer = cards[f"52:54:00:70:{slot:02x}:02"]
    namespace = f"lab{slot}"
    source, target = f"192.0.2.{4*slot+1}", f"192.0.2.{4*slot+2}"
    ip("netns", "add", namespace)
    ip("link", "set", peer, "netns", namespace)
    ip("-n", namespace, "addr", "add", target + "/30", "dev", peer)
    ip("-n", namespace, "link", "set", peer, "up")
    ip("addr", "add", source + "/30", "dev", client)
    ip("link", "set", client, "up")
    record("link", slot=slot, namespace=namespace, client=source, peer=target)
    return namespace, target


def dns_response(data, peer, runtime):
    check_runtime("dns", runtime)
    if data[2:] != DNS_QUERY:
        raise ValueError("Unexpected DNS question")
    if runtime == "python3":
        return data[:2] + DNS_ANSWER + socket.inet_pton(socket.AF_INET, peer)
    if runtime == "dnspython":
        import dns.message
        import dns.rrset
        query = dns.message.from_wire(data)
        question, = query.question
        if str(question.name) != "lab.test." or question.rdtype != dns.rdatatype.A:
            raise ValueError("Unexpected DNS question")
        reply = dns.message.make_response(query)
        reply.answer.append(dns.rrset.from_text("lab.test.", 60, "IN", "A", peer))
        return reply.to_wire()
    from dnslib import A, DNSRecord, QTYPE, RR
    query = DNSRecord.parse(data)
    if str(query.q.qname) != "lab.test." or query.q.qtype != QTYPE.A:
        raise ValueError("Unexpected DNS question")
    reply = query.reply()
    reply.add_answer(RR("lab.test.", QTYPE.A, ttl=60, rdata=A(peer)))
    return reply.pack()


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if self.server.protocol == "dns":
            reply = dns_response(data, self.server.server_address[0], self.server.runtime)
        elif data == b"lab-udp":
            reply = b"ok"
        else:
            return
        sock.sendto(reply, self.client_address)


class Stream(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        if self.server.protocol == "tcp":
            if self.rfile.read(7) == b"lab-tcp":
                self.wfile.write(b"ok")
            return
        if self.server.runtime == "python3":
            if self.rfile.readline(1024) != b"GET /health HTTP/1.1\r\n":
                return
            headers = http.client.parse_headers(self.rfile)
            if (headers.get_all("Host") == ["lab.test"] and "Transfer-Encoding" not in headers
                    and headers.get_all("Content-Length", ["0"]) == ["0"]):
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            return
        import h11
        httpd = h11.Connection(h11.SERVER)
        event = h11.NEED_DATA
        while event is h11.NEED_DATA:
            httpd.receive_data(self.connection.recv(1024))
            event = httpd.next_event()
        if (isinstance(event, h11.Request) and event.method == b"GET" and event.target == b"/health"
                and event.http_version == b"1.1" and (b"host", b"lab.test") in event.headers
                and isinstance(httpd.next_event(), h11.EndOfMessage)):
            reply = h11.Response(status_code=200, headers=[("Content-Length", "2"), ("Connection", "close")])
            self.wfile.write(httpd.send(reply) + httpd.send(h11.Data(data=b"ok")) + httpd.send(h11.EndOfMessage()))


@contextlib.contextmanager
def peer_namespace(namespace):
    with open("/proc/self/ns/net", "rb") as original, open("/run/netns/" + namespace, "rb") as other:
        os.setns(other.fileno())
        try:
            yield
        finally:
            os.setns(original.fileno())


def bind_service(svc, links):
    check_runtime(svc["protocol"], svc["runtime"])
    namespace, target = links[svc["link"]]
    addr = (target, svc["port"])
    # A bound socket stays in the peer namespace after this thread returns.
    with peer_namespace(namespace):
        if svc["protocol"] in ("udp", "dns"):
            server = socketserver.UDPServer(addr, Datagram)
        else:
            server = socketserver.TCPServer(addr, Stream)
    server.protocol = svc["protocol"]
    server.runtime = svc["runtime"]
    return server


def exchange(protocol, address, runtime):
    check_runtime(protocol, runtime)
    if protocol == "http":
        conn = http.client.HTTPConnection(*address, timeout=4)
        try:
            conn.request("GET", "/health", headers={"Host": "lab.test"})
            response = conn.getresponse()
            return (response.version == 11 and response.status == 200
                    and response.getheader("Content-Length") == "2" and response.read() == b"ok")
        finally:
            conn.close()
    if protocol == "tcp":
        with socket.create_connection(address, timeout=4) as sock:
            sock.sendall(b"lab-tcp")
            return sock.recv(2, socket.MSG_WAITALL) == b"ok"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect(address)
        if protocol == "dns":
            if runtime == "python3":
                transaction = os.urandom(2)
                sock.send(transaction + DNS_QUERY)
                expected = transaction + DNS_ANSWER + socket.inet_pton(socket.AF_INET, address[0])
                return sock.recv(512) == expected
            if runtime == "dnspython":
                import dns.message
                q = dns.message.make_query("lab.test.", "A")
                sock.send(q.to_wire())
                answer = dns.message.from_wire(sock.recv(512))
                return q.is_response(answer) and answer.answer[0][0].address == address[0]
            from dnslib import DNSRecord
            q = DNSRecord.question("lab.test")
            sock.send(q.pack())
            answer = DNSRecord.parse(sock.recv(512))
            return answer.header.id == q.header.id and str(answer.rr[0].rdata) == address[0]
        sock.send(b"lab-udp")
        return sock.recv(512) == b"ok"


def run(graph):
    def nodes(kind):
        return [node for node in graph.values() if node["kind"] == kind]

    machine, = nodes("machine")
    services = nodes("service")
    if len({(s["link"], s["protocol"]) for s in services}) != len(services):
        raise ValueError("Duplicate protocol on one link")
    install([node["name"] for node in nodes("package")])
    storage(machine["scratch_mib"])
    links = {n["slot"]: setup(n["slot"]) for n in nodes("link")}
    if subprocess.check_output(["ip", "route", "show", "default"]).strip():
        raise RuntimeError("The lab must have no default route")
    with contextlib.ExitStack() as stack:
        servers = [(svc, stack.enter_context(bind_service(svc, links))) for svc in services]
        for svc, server in servers:
            thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            stack.callback(server.shutdown)
            host, port = server.socket.getsockname()
            record_service("listening", svc, peer=host, port=port, link=svc["link"], runtime=svc["runtime"])
        for svc, server in servers:
            for _ in range(svc["requests"]):
                if not exchange(svc["protocol"], server.server_address, svc["runtime"]):
                    raise RuntimeError("Unexpected service response")
            record_service("verified", svc, requests=svc["requests"])
    print("LAB_COMPLETED", flush=True)


if __name__ == "__main__":
    run(json.loads((LAB / "graph.json").read_text()))
