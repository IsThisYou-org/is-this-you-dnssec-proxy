#!/usr/bin/env python3
"""Upstream selection, health checks, serials, and UDP truncation."""

from __future__ import annotations

import datetime
import ipaddress
import os
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from wsgiref.simple_server import make_server

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "head"))

from ity.app import make_application
from ity.cli import main as admin_main
from ity.store import Store

ORIGIN = dns.name.from_text("example.test.")
WWW = dns.name.from_text("www.example.test.")
BIG = dns.name.from_text("big.example.test.")
WIDE = dns.name.from_text("wide.example.test.")
TOKEN = "token-upstream"
CURRENT_SERIAL = 202
STALE_SERIAL = 100
SLOW_DELAY = 0.6
BIG_COUNT = 20


def read_exact(sock, size):
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise AssertionError("short read")
        buf += chunk
    return buf


class Upstream(threading.Thread):

    def __init__(self, serial, delay=0.0, respond=True, force_tc=False):
        super().__init__(daemon=True)
        self.serial = serial
        self.delay = delay
        self.respond = respond
        self.force_tc = force_tc
        self.udp_count = 0
        self.tcp_count = 0
        self.a_count = 0
        self.soa_count = 0
        self.lock = threading.Lock()
        self.halt = threading.Event()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.port))
        self.tcp.listen(32)
        self.udp.setblocking(False)
        self.tcp.setblocking(False)

    def counts(self):
        with self.lock:
            return self.udp_count, self.tcp_count, self.a_count, self.soa_count

    def stop(self):
        self.halt.set()
        for sock in (self.udp, self.tcp):
            try:
                sock.close()
            except OSError:
                pass
        self.join(timeout=2)

    def run(self):
        while not self.halt.is_set():
            try:
                readable, _writable, _errors = select.select([self.udp, self.tcp], [], [], 0.05)
            except (OSError, ValueError):
                break
            if self.udp in readable:
                while not self.halt.is_set():
                    try:
                        data, peer = self.udp.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except OSError:
                        return
                    try:
                        reply = self.handle(data, via_tcp=False)
                        if reply is not None and not self.halt.is_set():
                            self.udp.sendto(reply.to_wire(), peer)
                    except OSError:
                        return
                    except Exception:  # noqa: BLE001 - keep the server alive and show the fault
                        traceback.print_exc()
            if self.tcp in readable:
                while not self.halt.is_set():
                    try:
                        conn, _peer = self.tcp.accept()
                    except BlockingIOError:
                        break
                    except OSError:
                        return
                    threading.Thread(target=self.serve_tcp, args=(conn, ), daemon=True).start()

    def serve_tcp(self, conn):
        conn.settimeout(2)
        try:
            header = read_exact(conn, 2)
            body = read_exact(conn, int.from_bytes(header, "big"))
            reply = self.handle(body, via_tcp=True)
            if reply is None:
                return
            wire = reply.to_wire()
            conn.sendall(len(wire).to_bytes(2, "big") + wire)
        except (OSError, AssertionError):
            return
        finally:
            conn.close()

    def handle(self, wire, via_tcp):
        query = dns.message.from_wire(wire)
        question = query.question[0]
        with self.lock:
            if via_tcp:
                self.tcp_count += 1
            else:
                self.udp_count += 1
            if question.rdtype == dns.rdatatype.SOA:
                self.soa_count += 1
            elif question.rdtype == dns.rdatatype.A:
                self.a_count += 1
            respond = self.respond
            delay = self.delay
            force_tc = self.force_tc
        if not respond:
            return None
        if delay:
            time.sleep(delay)
        if self.halt.is_set():
            return None
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        if not via_tcp and force_tc and question.name == WIDE:
            response.flags |= dns.flags.TC
            return response
        name = question.name
        if name == ORIGIN and question.rdtype == dns.rdatatype.SOA:
            response.answer.append(self._soa())
            return response
        if name == WWW and question.rdtype == dns.rdatatype.A:
            response.answer.append(dns.rrset.from_text(WWW, 300, "IN", "A", "192.0.2.80"))
            return response
        if name == WIDE and question.rdtype == dns.rdatatype.TXT:
            response.answer.append(dns.rrset.from_text(WIDE, 300, "IN", "TXT", '"wide-record"'))
            return response
        if name == BIG and question.rdtype == dns.rdatatype.TXT:
            response.answer.append(big_txt())
            return response
        if name == ORIGIN or name.is_subdomain(ORIGIN):
            response.set_rcode(dns.rcode.NXDOMAIN)
            response.authority.append(self._soa())
            return response
        response.set_rcode(dns.rcode.REFUSED)
        response.flags &= ~dns.flags.AA
        return response

    def _soa(self):
        return dns.rrset.from_text(ORIGIN, 300, "IN", "SOA",
                                   f"ns.example.test. hostmaster.example.test. {self.serial} 3600 600 86400 300")


def big_txt():
    rrset = dns.rrset.RRset(BIG, dns.rdataclass.IN, dns.rdatatype.TXT)
    for number in range(BIG_COUNT):
        text = f"{number:02d}" + ("x" * 100)
        rrset.add(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, '"' + text + '"'), 300)
    return rrset


def make_certs(directory: Path):
    now = datetime.datetime.now(datetime.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ity-test-ca")])
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(
        ca_key.public_key()).serial_number(1).not_valid_before(now - datetime.timedelta(
            days=1)).not_valid_after(now + datetime.timedelta(days=2)).add_extension(
                x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(
        NameOID.COMMON_NAME, "127.0.0.1")])).issuer_name(ca_cert.subject).public_key(
            key.public_key()).serial_number(2).not_valid_before(now - datetime.timedelta(
                days=1)).not_valid_after(now + datetime.timedelta(days=2)).add_extension(
                    x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
                    critical=False).sign(ca_key, hashes.SHA256()))
    ca_path = directory / "ca.pem"
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ca_path, cert_path, key_path


def exchange(port, query, tcp, timeout=5):
    wire = query.to_wire()
    if tcp:
        sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        try:
            sock.sendall(len(wire).to_bytes(2, "big") + wire)
            header = read_exact(sock, 2)
            body = read_exact(sock, int.from_bytes(header, "big"))
        finally:
            sock.close()
        return body, dns.message.from_wire(body)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(wire, ("127.0.0.1", port))
        data, _peer = sock.recvfrom(65535)
    finally:
        sock.close()
    return data, dns.message.from_wire(data)


def query_for(name, rdtype, payload=None):
    if payload is None:
        return dns.message.make_query(name, rdtype, use_edns=False)
    return dns.message.make_query(name, rdtype, use_edns=0, want_dnssec=True, payload=payload)


def wait_until(predicate, timeout=20):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = predicate()
        except Exception as exc:  # noqa: BLE001 - the proxy may still be loading
            last = exc
        else:
            if last:
                return last
        time.sleep(0.2)
    raise AssertionError(f"condition not met: {last!r}")


def txt_values(message, name):
    rrset = message.find_rrset(message.answer, name, dns.rdataclass.IN, dns.rdatatype.TXT)
    return [item.to_text() for item in rrset]


def assert_truncated(port, payload, keys):
    query = query_for(BIG, dns.rdatatype.TXT, payload)
    udp_wire, udp = exchange(port, query, tcp=False)
    limit = 512 if payload is None else min(payload, 1232)
    assert len(udp_wire) <= limit, len(udp_wire)
    assert dns.flags.TC in udp.flags
    assert dns.flags.AA in udp.flags
    assert udp.rcode() == dns.rcode.NOERROR
    assert udp.question[0].name == BIG
    assert udp.question[0].rdtype == dns.rdatatype.TXT
    udp_txt = txt_values(udp, BIG)
    tcp_wire, tcp = exchange(port, query, tcp=True)
    assert dns.flags.TC not in tcp.flags
    assert len(tcp_wire) > limit
    tcp_txt = txt_values(tcp, BIG)
    assert len(tcp_txt) == BIG_COUNT
    assert len(udp_txt) == len(set(udp_txt))
    assert 0 < len(udp_txt) < len(tcp_txt)
    assert set(udp_txt) < set(tcp_txt)
    tcp_set = tcp.find_rrset(tcp.answer, BIG, dns.rdataclass.IN, dns.rdatatype.TXT)
    tcp_sig = tcp.find_rrset(tcp.answer, BIG, dns.rdataclass.IN, dns.rdatatype.RRSIG, dns.rdatatype.TXT)
    dns.dnssec.validate(tcp_set, tcp_sig, {ORIGIN: keys})
    assert tcp_sig[0].algorithm == 14
    assert len(tcp_sig[0].signature) == 96


def main():
    proxy_bin = ROOT / "proxy" / "ity-proxy"
    if not proxy_bin.is_file():
        raise SystemExit(f"build the proxy first: {proxy_bin}")
    fast = Upstream(CURRENT_SERIAL, force_tc=True)
    slow = Upstream(CURRENT_SERIAL, delay=SLOW_DELAY)
    stale = Upstream(STALE_SERIAL)
    blackhole = Upstream(CURRENT_SERIAL, respond=False)
    decoy = Upstream(CURRENT_SERIAL)
    servers = (fast, slow, stale, blackhole, decoy)
    for server in servers:
        server.start()
    with tempfile.TemporaryDirectory(prefix="ity-upstream-") as tmp:
        directory = Path(tmp)
        token_path = directory / "ity_token"
        token_path.write_text(TOKEN + "\n")
        token_path.chmod(0o400)
        ca_path, cert_path, key_path = make_certs(directory)
        db_path = directory / "ity.sqlite"
        log_path = directory / "proxy.log"
        assert admin_main(["--db", str(db_path), "proxy", "add", "127.0.0.1", TOKEN]) == 0
        assert admin_main(["--db", str(db_path), "zone", "add", "example.test"]) == 0
        assert admin_main(["--db", str(db_path), "upstream", "add", "example.test", "127.0.0.1", str(decoy.port)]) == 0
        assert admin_main(["--db", str(db_path), "keys", "generate", "example.test"]) == 0
        for server in (fast, slow, stale, blackhole):
            assert admin_main(
                ["--db", str(db_path), "proxy", "upstream", "add", "127.0.0.1", "127.0.0.1",
                 str(server.port)]) == 0
        store = Store(str(db_path))
        _generation, _updated, document = store.snapshot("127.0.0.1")
        sent = {(item["address"], item["port"]) for item in document["zones"][0]["upstreams"]}
        assert sent == {("127.0.0.1", server.port) for server in (fast, slow, stale, blackhole)}
        app = make_application(store, None)
        httpd = make_server("127.0.0.1", 0, app)
        https_port = httpd.server_address[1]
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        dns_sock = socket.socket()
        dns_sock.bind(("127.0.0.1", 0))
        dns_port = dns_sock.getsockname()[1]
        dns_sock.close()
        log_file = log_path.open("w")
        env = os.environ.copy()
        env.update({
            "ITY_CONFIG_URL": f"https://127.0.0.1:{https_port}/v1/config",
            "ITY_TOKEN_FILE": str(token_path),
            "ITY_CA_FILE": str(ca_path),
            "ITY_POLL_SECONDS": "1",
            "ITY_LISTEN_ADDR": "127.0.0.1",
            "ITY_LISTEN_PORT": str(dns_port),
            "ITY_LOG_STDERR": "Y",
        })
        proxy = subprocess.Popen([str(proxy_bin)], env=env, stdout=log_file, stderr=subprocess.STDOUT)
        try:
            run_checks(dns_port, log_path, fast, slow, stale, blackhole, decoy)
            print("upstream test ok")
        except Exception:
            log_file.flush()
            print(log_path.read_text()[-5000:], file=sys.stderr)
            for server in servers:
                print(server.port, server.counts(), file=sys.stderr)
            raise
        finally:
            proxy.terminate()
            try:
                proxy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy.kill()
            httpd.shutdown()
            log_file.close()
            for server in servers:
                server.stop()


def run_checks(dns_port, log_path, fast, slow, stale, blackhole, decoy):

    def ready():
        _wire, message = exchange(dns_port, query_for(ORIGIN, dns.rdatatype.DNSKEY, 1232), tcp=False)
        rrset = message.find_rrset(message.answer, ORIGIN, dns.rdataclass.IN, dns.rdatatype.DNSKEY)
        return rrset if rrset else False

    keys = wait_until(ready, timeout=20)
    # The first health pass finishes before the proxy reads a query.
    assert fast.counts()[3] >= 1
    assert slow.counts()[3] >= 1
    assert stale.counts()[3] >= 1
    assert blackhole.counts()[3] >= 1
    assert blackhole.counts()[1] == 0
    assert decoy.counts()[0] == 0
    log = log_path.read_text()
    assert f"upstream 127.0.0.1:{blackhole.port} for example.test. is down" in log
    assert f"upstream 127.0.0.1:{stale.port} for example.test. serial {STALE_SERIAL} is behind {CURRENT_SERIAL}" in log

    for _ in range(12):
        _wire, message = exchange(dns_port, query_for(WWW, dns.rdatatype.A, 1232), tcp=False)
        assert message.rcode() == dns.rcode.NOERROR and message.answer
    assert fast.counts()[2] == 12
    assert slow.counts()[2] == 0
    assert stale.counts()[2] == 0
    assert blackhole.counts()[2] == 0
    assert decoy.counts()[0] == 0

    tcp_before = fast.counts()[1]
    _wire, wide = exchange(dns_port, query_for(WIDE, dns.rdatatype.TXT, 1232), tcp=False)
    assert dns.flags.TC not in wide.flags
    assert txt_values(wide, WIDE) == ['"wide-record"']
    assert fast.counts()[1] == tcp_before + 1
    assert blackhole.counts()[1] == 0

    assert_truncated(dns_port, 512, keys)
    assert_truncated(dns_port, None, keys)
    assert_truncated(dns_port, 4096, keys)
    assert blackhole.counts()[1] == 0

    fast.respond = False
    a_before = fast.counts()[2]
    started = time.monotonic()
    _wire, failed_over = exchange(dns_port, query_for(WWW, dns.rdatatype.A, 1232), tcp=False)
    elapsed = time.monotonic() - started
    assert failed_over.rcode() == dns.rcode.NOERROR and failed_over.answer
    assert elapsed < 2.5, elapsed
    assert fast.counts()[2] == a_before + 1
    assert fast.counts()[1] == tcp_before + 1
    assert slow.counts()[2] == 1
    assert stale.counts()[2] == 0

    down_line = f"upstream 127.0.0.1:{fast.port} for example.test. is down"

    def marked_down():
        return down_line in log_path.read_text()

    wait_until(marked_down, timeout=45)
    a_after_down = fast.counts()[2]
    for _ in range(4):
        _wire, message = exchange(dns_port, query_for(WWW, dns.rdatatype.A, 1232), tcp=False)
        assert message.answer
    assert fast.counts()[2] == a_after_down
    assert slow.counts()[2] == 5
    assert stale.counts()[2] == 0
    assert blackhole.counts()[1] == 0
    assert blackhole.counts()[2] == 0
    assert decoy.counts()[0] == 0


if __name__ == "__main__":
    main()
