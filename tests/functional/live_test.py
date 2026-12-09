#!/usr/bin/env python3
"""Run an unsigned authority, the head end and the proxy, then check signatures."""

from __future__ import annotations

import base64
import datetime
import ipaddress
import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from wsgiref.simple_server import make_server

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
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
WIDE = dns.name.from_text("wide.test.")
OTHER = dns.name.from_text("other.test.")
WWW = dns.name.from_text("www.example.test.")
ALIAS = dns.name.from_text("alias.example.test.")
CHILD = dns.name.from_text("child.example.test.")
NSNAME = dns.name.from_text("ns.example.test.")
CHILD_NS = dns.name.from_text("ns.child.example.test.")
TOKEN = "token-one"


class Unsigned(threading.Thread):

    def __init__(self):
        super().__init__(daemon=True)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.port))
        self.tcp.listen(16)
        self.udp.setblocking(False)
        self.tcp.setblocking(False)
        self._stop = threading.Event()
        self.soa_minimum = 86400

    @property
    def soa(self):
        return dns.rrset.from_text(ORIGIN, 86400, "IN", "SOA",
                                   f"ns.example.test. hostmaster.example.test. 1 3600 600 86400 {self.soa_minimum}")

    def stop(self):
        self._stop.set()

    def run(self):
        while not self._stop.is_set():
            try:
                readable, _writable, _errors = select.select([self.udp, self.tcp], [], [], 0.05)
            except (OSError, ValueError):
                break
            if self.udp in readable:
                while not self._stop.is_set():
                    try:
                        data, peer = self.udp.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except OSError:
                        return
                    try:
                        self.udp.sendto(self.answer(data).to_wire(), peer)
                    except OSError:
                        return
            if self.tcp in readable:
                while not self._stop.is_set():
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
            header = self._read(conn, 2)
            if header is None:
                return
            size = int.from_bytes(header, "big")
            body = self._read(conn, size)
            if body is None:
                return
            wire = self.answer(body).to_wire()
            conn.sendall(len(wire).to_bytes(2, "big") + wire)
        finally:
            conn.close()

    @staticmethod
    def _read(conn, size):
        buf = b""
        while len(buf) < size:
            chunk = conn.recv(size - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    def answer(self, wire):
        query = dns.message.from_wire(wire)
        question = query.question[0]
        response = dns.message.make_response(query)
        name = question.name
        if name == WIDE and question.rdtype == dns.rdatatype.SOA:
            response.flags |= dns.flags.AA
            response.answer.append(
                dns.rrset.from_text(WIDE, 300, "IN", "SOA",
                                    "ns.wide.test. hostmaster.wide.test. 1 3600 600 86400 300"))
            return response
        if name == WIDE and question.rdtype == dns.rdatatype.A:
            response.flags |= dns.flags.AA
            response.answer.append(dns.rrset.from_text(WIDE, 120, "IN", "A", "192.0.2.14"))
            return response
        if name == OTHER and question.rdtype == dns.rdatatype.A:
            response.flags |= dns.flags.AA
            response.answer.append(dns.rrset.from_text(OTHER, 86400, "IN", "A", "192.0.2.9"))
            return response
        if not name.is_subdomain(ORIGIN):
            response.set_rcode(dns.rcode.REFUSED)
            response.flags &= ~dns.flags.AA
            return response
        if name != CHILD and name.is_subdomain(CHILD):
            response.flags &= ~dns.flags.AA
            response.authority.append(dns.rrset.from_text(CHILD, 300, "IN", "NS", "ns.child.example.test."))
            response.additional.append(dns.rrset.from_text(CHILD_NS, 300, "IN", "A", "192.0.2.50"))
            return response
        response.flags |= dns.flags.AA
        if name == ORIGIN and question.rdtype == dns.rdatatype.SOA:
            response.answer.append(self.soa)
            return response
        if name == ORIGIN and question.rdtype == dns.rdatatype.A:
            response.answer.append(dns.rrset.from_text(ORIGIN, 45, "IN", "A", "192.0.2.10"))
            return response
        if name == ORIGIN and question.rdtype == dns.rdatatype.NS:
            response.answer.append(dns.rrset.from_text(ORIGIN, 86400, "IN", "NS", "ns.example.test."))
            return response
        if name == ORIGIN and question.rdtype == dns.rdatatype.DNSKEY:
            response.answer.append(dns.rrset.from_text(ORIGIN, 300, "IN", "DNSKEY", "256 3 13 " + ("AA" * 44)))
            return response
        if name == WWW and question.rdtype == dns.rdatatype.A:
            response.answer.append(dns.rrset.from_text(WWW, 86400, "IN", "A", "192.0.2.80"))
            return response
        if name == WWW and question.rdtype == dns.rdatatype.AAAA:
            response.answer.append(dns.rrset.from_text(WWW, 120, "IN", "AAAA", "2001:db8::80"))
            return response
        if name == ALIAS and question.rdtype != dns.rdatatype.CNAME:
            response.answer.append(dns.rrset.from_text(ALIAS, 300, "IN", "CNAME", "www.example.test."))
            return response
        if name in (ORIGIN, WWW, ALIAS, NSNAME, CHILD):
            response.set_rcode(dns.rcode.NOERROR)
            response.authority.append(self.soa)
            return response
        response.set_rcode(dns.rcode.NXDOMAIN)
        response.authority.append(self.soa)
        return response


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


def query(port, name, rdtype, tcp=False, ednsflags=None):
    message = dns.message.make_query(name, rdtype)
    if ednsflags is not None:
        message.use_edns(edns=0, ednsflags=ednsflags, payload=1232)
    where = "127.0.0.1"
    if tcp:
        return dns.query.tcp(message, where, port=port, timeout=3)
    return dns.query.udp(message, where, port=port, timeout=3)


def dnskeys(port, origin=ORIGIN):
    response = query(port, origin, dns.rdatatype.DNSKEY, ednsflags=dns.flags.DO)
    return response.find_rrset(response.answer, origin, dns.rdataclass.IN, dns.rdatatype.DNSKEY)


def validate(rrset, sigset, keys, origin=ORIGIN):
    dns.dnssec.validate(rrset, sigset, {origin: keys})


def signature_octets(algorithm):
    if algorithm == 13:
        return 64
    if algorithm == 14:
        return 96
    raise AssertionError(algorithm)


def assert_rrsigs(response, algorithm):
    found = False
    width = signature_octets(algorithm)
    for section in (response.answer, response.authority, response.additional):
        for rrset in section:
            if rrset.rdtype != dns.rdatatype.RRSIG:
                continue
            for rr in rrset:
                found = True
                if rr.algorithm != algorithm or len(rr.signature) != width:
                    raise AssertionError(rr.to_text())
    if not found:
        raise AssertionError("response has no RRSIG")


def write_delv_anchor(path: Path, origin: dns.name.Name, dnskey) -> None:
    key_b64 = base64.b64encode(dnskey.key).decode("ascii")
    path.write_text("trust-anchors {\n"
                    f'    {origin} static-key {dnskey.flags} {dnskey.protocol} {dnskey.algorithm} "{key_b64}";\n'
                    "};\n")


def write_unbound_config(path: Path, port: int, origin: dns.name.Name, dnskey) -> None:
    key_b64 = base64.b64encode(dnskey.key).decode("ascii")
    anchor = f"{origin} DNSKEY {dnskey.flags} {dnskey.protocol} {dnskey.algorithm} {key_b64}"
    # unbound treats the test. TLD as a built-in empty zone. nodefault
    # lets the stub reach the proxy. localhost queries are off by default.
    path.write_text("server:\n"
                    "    do-ip6: no\n"
                    "    do-not-query-localhost: no\n"
                    "    username: \"\"\n"
                    "    local-zone: \"test.\" nodefault\n"
                    f"    trust-anchor: \"{anchor}\"\n"
                    "stub-zone:\n"
                    f"    name: \"{origin}\"\n"
                    f"    stub-addr: 127.0.0.1@{port}\n")


def assert_delv(port, anchor: Path, qname: str, qtype: str, zone: str, algorithm: int) -> None:
    # +root= names the trust-anchor owner. delv's -a file otherwise
    # loads only the DNS root, and this zone is not the root.
    result = subprocess.run(
        [
            "delv", "@127.0.0.1", "-4", "-a",
            str(anchor), "-p",
            str(port), f"+root={zone}", "+dnssec", "+multiline=0", qname, qtype
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    text = result.stdout + result.stderr
    if result.returncode != 0 or "fully validated" not in text.lower():
        raise AssertionError(text)
    if not re.search(rf"RRSIG\s+{qtype}\s+{algorithm}\s", text, re.IGNORECASE):
        raise AssertionError(f"delv did not show an algorithm {algorithm} RRSIG\n" + text)


def assert_unbound(config: Path, qname: str, qtype: str) -> None:
    result = subprocess.run(
        ["unbound-host", "-C", str(config), "-4", "-v", "-t", qtype, qname],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    text = result.stdout + result.stderr
    if result.returncode != 0 or "(secure)" not in text.lower():
        raise AssertionError(text)


def assert_drill(port, anchor: Path, qname: str, qtype: str, algorithm: int) -> None:
    result = subprocess.run(
        ["drill", "-S", "-k", str(anchor), "-p",
         str(port), qname, qtype, "@127.0.0.1"],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    text = result.stdout + result.stderr
    if result.returncode != 0 or "BOGUS" in text.upper() or "Chase successful" not in text:
        raise AssertionError(text)
    if not re.search(rf"alg:\s*{algorithm}\b", text):
        raise AssertionError(f"drill did not validate algorithm {algorithm}\n" + text)


def wait_until(predicate, timeout=15):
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
        time.sleep(0.3)
    raise AssertionError(f"condition not met: {last!r}")


def nsec_types(response, owner):
    return set(nsec_of(response, owner).to_text().split()[1:])


def check_overrides(db_path, dns_port, unsigned):
    """Zone override, config default, hard-coded bitmap fallback, and ttl bounds."""

    def bitmap(name, rdtype):
        message = query(dns_port, name, rdtype, ednsflags=dns.flags.DO)
        assert message.rcode() == dns.rcode.NOERROR and not message.answer
        return nsec_types(message, name), message

    assert admin_main([
        "--db",
        str(db_path), "defaults", "set", "--apex-types", "SOA,NS,DNSKEY,TXT", "--below-apex-types", "TXT", "--ttl-max",
        "120"
    ]) == 0

    def default_applied():
        types, _message = bitmap(WWW, dns.rdatatype.MX)
        www = query(dns_port, WWW, dns.rdatatype.A, ednsflags=dns.flags.DO)
        if not www.answer:
            return False
        return types == {"TXT", "RRSIG", "NSEC"} and www.answer[0].ttl == 120

    assert wait_until(default_applied)
    apex_types, _apex = bitmap(ORIGIN, dns.rdatatype.AAAA)
    assert apex_types == {"SOA", "NS", "DNSKEY", "TXT", "RRSIG", "NSEC"}

    assert admin_main([
        "--db",
        str(db_path), "zone", "tune", "example.test", "--apex-types", "SOA,NS,MX", "--below-apex-types", "TXT,CNAME",
        "--ttl-max", "200", "--ttl-min", "80"
    ]) == 0
    unsigned.soa_minimum = 10

    def zone_applied():
        types, message = bitmap(WWW, dns.rdatatype.MX)
        www = query(dns_port, WWW, dns.rdatatype.A, ednsflags=dns.flags.DO)
        apex = query(dns_port, ORIGIN, dns.rdatatype.A, ednsflags=dns.flags.DO)
        if not www.answer or not apex.answer:
            return False
        soa = message.find_rrset(message.authority, ORIGIN, dns.rdataclass.IN, dns.rdatatype.SOA)
        nsec = message.find_rrset(message.authority, WWW, dns.rdataclass.IN, dns.rdatatype.NSEC)
        return (types == {"TXT", "CNAME", "RRSIG", "NSEC"} and www.answer[0].ttl == 200 and apex.answer[0].ttl == 80
                and soa[0].minimum == 80 and soa.ttl == 200 and nsec.ttl == 200)

    assert wait_until(zone_applied)
    overridden, _message = bitmap(ORIGIN, dns.rdatatype.AAAA)
    assert overridden == {"SOA", "NS", "MX", "RRSIG", "NSEC"}

    assert admin_main([
        "--db",
        str(db_path), "zone", "tune", "example.test", "--clear-apex-types", "--clear-below-apex-types",
        "--clear-ttl-max", "--clear-ttl-min"
    ]) == 0
    unsigned.soa_minimum = 86400

    def cleared_to_default():
        types, _message = bitmap(WWW, dns.rdatatype.MX)
        www = query(dns_port, WWW, dns.rdatatype.A, ednsflags=dns.flags.DO)
        return bool(www.answer) and types == {"TXT", "RRSIG", "NSEC"} and www.answer[0].ttl == 120

    assert wait_until(cleared_to_default)
    assert admin_main(
        ["--db",
         str(db_path), "defaults", "set", "--clear-apex-types", "--clear-below-apex-types", "--clear-ttl-max"]) == 0

    def hard_fallback():
        types, _message = bitmap(WWW, dns.rdatatype.TXT)
        www = query(dns_port, WWW, dns.rdatatype.A, ednsflags=dns.flags.DO)
        return bool(www.answer) and "A" in types and "MX" in types and "TXT" not in types and www.answer[0].ttl == 300

    assert wait_until(hard_fallback)

    assert admin_main(["--db", str(db_path), "zone", "add", "other.test"]) == 0
    assert admin_main(["--db", str(db_path), "keys", "generate", "other.test"]) == 0

    def other_answers():
        message = query(dns_port, OTHER, dns.rdatatype.A, ednsflags=dns.flags.DO)
        return message.rcode() == dns.rcode.NOERROR and message.answer

    assert wait_until(other_answers)
    assert admin_main(["--db", str(db_path), "proxy", "zones", "127.0.0.1", "example.test"]) == 0

    def other_hidden():
        message = query(dns_port, OTHER, dns.rdatatype.A)
        kept = query(dns_port, WWW, dns.rdatatype.A)
        return message.rcode() == dns.rcode.REFUSED and kept.rcode() == dns.rcode.NOERROR and kept.answer

    assert wait_until(other_hidden)
    assert admin_main(["--db", str(db_path), "proxy", "zones", "127.0.0.1", "--all"]) == 0
    assert wait_until(other_answers)


def nsec_of(response, owner):
    rrset = response.find_rrset(response.authority, owner, dns.rdataclass.IN, dns.rdatatype.NSEC)
    return rrset[0]


def main():
    proxy_bin = ROOT / "proxy" / "ity-proxy"
    if not proxy_bin.is_file():
        raise SystemExit(f"build the proxy first: {proxy_bin}")
    missing = [name for name in ("drill", "delv", "unbound-host") if shutil.which(name) is None]
    if missing:
        raise SystemExit("missing " + ", ".join(missing))
    with tempfile.TemporaryDirectory(prefix="ity-live-") as tmp:
        directory = Path(tmp)
        token_path = directory / "ity_token"
        token_path.write_text(TOKEN + "\n")
        token_path.chmod(0o400)
        ca_path, cert_path, key_path = make_certs(directory)
        db_path = directory / "ity.sqlite"
        log_path = directory / "proxy.log"
        unsigned = Unsigned()
        unsigned.start()
        assert admin_main(["--db", str(db_path), "proxy", "add", "127.0.0.1", TOKEN]) == 0
        assert admin_main(["--db", str(db_path), "zone", "add", "example.test"]) == 0
        assert admin_main(["--db", str(db_path), "zone", "add", "wide.test", "--algorithm", "14"]) == 0
        assert admin_main(
            ["--db", str(db_path), "proxy", "upstream", "add", "127.0.0.1", "127.0.0.1",
             str(unsigned.port)]) == 0
        assert admin_main(["--db", str(db_path), "keys", "generate", "example.test"]) == 0
        assert admin_main(["--db", str(db_path), "keys", "generate", "wide.test"]) == 0
        store = Store(str(db_path))
        assert store.get_zone("example.test").algorithm == 13
        assert store.get_zone("wide.test").algorithm == 14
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
            "ITY_TOKEN": "this-must-be-ignored",
        })
        proxy = subprocess.Popen([str(proxy_bin)], env=env, stdout=log_file, stderr=subprocess.STDOUT)
        try:
            keys = wait_until(lambda: dnskeys(dns_port))
            ksks = [rr for rr in keys if rr.flags & 1]
            zsks = [rr for rr in keys if not (rr.flags & 1)]
            assert len(ksks) == 1 and len(zsks) == 1
            assert ksks[0].algorithm == zsks[0].algorithm == 13
            assert len(ksks[0].key) == len(zsks[0].key) == 64
            assert zsks[0].key != b"\x00" * 64
            response = query(dns_port, WWW, dns.rdatatype.A, ednsflags=dns.flags.DO)
            www = response.find_rrset(response.answer, WWW, dns.rdataclass.IN, dns.rdatatype.A)
            www_sig = response.find_rrset(response.answer, WWW, dns.rdataclass.IN, dns.rdatatype.RRSIG,
                                          dns.rdatatype.A)
            assert www.ttl == 300
            assert www_sig[0].algorithm == 13
            assert len(www_sig[0].signature) == 64
            assert www_sig[0].key_tag == dns.dnssec.key_id(zsks[0])
            assert www_sig[0].expiration - www_sig[0].inception == 7200
            validate(www, www_sig, keys)
            assert_rrsigs(response, 13)
            dnskey_response = query(dns_port, ORIGIN, dns.rdatatype.DNSKEY, ednsflags=dns.flags.DO)
            assert_rrsigs(dnskey_response, 13)
            wide_keys = dnskeys(dns_port, WIDE)
            wide_ksks = [rr for rr in wide_keys if rr.flags & 1]
            wide_zsks = [rr for rr in wide_keys if not (rr.flags & 1)]
            assert len(wide_ksks) == 1 and len(wide_zsks) == 1
            assert wide_ksks[0].algorithm == wide_zsks[0].algorithm == 14
            assert len(wide_ksks[0].key) == len(wide_zsks[0].key) == 96
            wide_response = query(dns_port, WIDE, dns.rdatatype.A, ednsflags=dns.flags.DO)
            wide_a = wide_response.find_rrset(wide_response.answer, WIDE, dns.rdataclass.IN, dns.rdatatype.A)
            wide_sig = wide_response.find_rrset(wide_response.answer, WIDE, dns.rdataclass.IN, dns.rdatatype.RRSIG,
                                                dns.rdatatype.A)
            assert wide_sig[0].algorithm == 14
            assert len(wide_sig[0].signature) == 96
            assert wide_sig[0].key_tag == dns.dnssec.key_id(wide_zsks[0])
            validate(wide_a, wide_sig, wide_keys, WIDE)
            assert_rrsigs(wide_response, 14)
            apex = query(dns_port, ORIGIN, dns.rdatatype.A, ednsflags=dns.flags.DO)
            apex_a = apex.find_rrset(apex.answer, ORIGIN, dns.rdataclass.IN, dns.rdatatype.A)
            assert apex_a.ttl == 45
            soa_msg = query(dns_port, ORIGIN, dns.rdatatype.SOA, ednsflags=dns.flags.DO)
            soa = soa_msg.find_rrset(soa_msg.answer, ORIGIN, dns.rdataclass.IN, dns.rdatatype.SOA)
            assert soa.ttl == 300 and soa[0].minimum == 300
            missing_name = dns.name.from_text("no.such.example.test.")
            missing = query(dns_port, missing_name, dns.rdatatype.A, ednsflags=dns.flags.DO)
            assert missing.rcode() == dns.rcode.NOERROR
            assert not missing.answer
            nsec = nsec_of(missing, missing_name)
            assert nsec.next.labels[0] == b"\x00"
            nsec_text = nsec.to_text().split()
            assert "NXNAME" in nsec_text or "TYPE128" in nsec_text
            assert "A" not in nsec_text[1:]
            nsec_set = missing.find_rrset(missing.authority, missing_name, dns.rdataclass.IN, dns.rdatatype.NSEC)
            nsec_sig = missing.find_rrset(missing.authority, missing_name, dns.rdataclass.IN, dns.rdatatype.RRSIG,
                                          dns.rdatatype.NSEC)
            validate(nsec_set, nsec_sig, keys)
            assert_rrsigs(missing, 13)
            nodata = query(dns_port, WWW, dns.rdatatype.TXT, ednsflags=dns.flags.DO)
            assert nodata.rcode() == dns.rcode.NOERROR and not nodata.answer
            nodata_nsec = nsec_of(nodata, WWW)
            nodata_types = set(nodata_nsec.to_text().split()[1:])
            assert "TXT" not in nodata_types
            assert "A" in nodata_types and "MX" in nodata_types
            assert "NXNAME" not in nodata_types and "TYPE128" not in nodata_types
            plain = query(dns_port, missing_name, dns.rdatatype.A)
            assert plain.rcode() == dns.rcode.NXDOMAIN
            assert not any(rr.rdtype == dns.rdatatype.NSEC for rr in plain.authority)
            restored = query(dns_port, missing_name, dns.rdatatype.A, ednsflags=dns.flags.DO | 0x4000)
            assert restored.rcode() == dns.rcode.NXDOMAIN
            assert (restored.ednsflags & 0x4000) != 0
            formerr = query(dns_port, WWW, 128, ednsflags=dns.flags.DO)
            assert formerr.rcode() == dns.rcode.FORMERR
            tcp_response = query(dns_port, WWW, dns.rdatatype.A, tcp=True, ednsflags=dns.flags.DO)
            assert tcp_response.answer
            referral = query(dns_port,
                             dns.name.from_text("www.child.example.test."),
                             dns.rdatatype.A,
                             ednsflags=dns.flags.DO)
            assert dns.flags.AA not in referral.flags
            assert any(rr.rdtype == dns.rdatatype.NS for rr in referral.authority)
            assert not any(rr.rdtype == dns.rdatatype.RRSIG and rr.covers == dns.rdatatype.NS
                           for rr in referral.authority)
            referral_nsec = nsec_of(referral, CHILD)
            assert referral_nsec.next.labels[0] == b"child\x00"
            old_zsk = dns.dnssec.key_id(zsks[0])
            assert admin_main(["--db", str(db_path), "zsk", "start", "example.test"]) == 0
            rolled = wait_until(lambda: len([rr for rr in dnskeys(dns_port) if not (rr.flags & 1)]) == 2)
            still = query(dns_port, WWW, dns.rdatatype.A, ednsflags=dns.flags.DO)
            still_sig = still.find_rrset(still.answer, WWW, dns.rdataclass.IN, dns.rdatatype.RRSIG, dns.rdatatype.A)
            assert still_sig[0].key_tag == old_zsk
            assert admin_main(["--db", str(db_path), "zsk", "switch", "example.test", "--force"]) == 0

            def switched():
                message = query(dns_port, WWW, dns.rdatatype.A, ednsflags=dns.flags.DO)
                sig = message.find_rrset(message.answer, WWW, dns.rdataclass.IN, dns.rdatatype.RRSIG, dns.rdatatype.A)
                return sig[0].key_tag != old_zsk and sig[0].algorithm == 13 and len(sig[0].signature) == 64

            assert wait_until(switched)
            rolled_keys = dnskeys(dns_port)
            assert len([rr for rr in rolled_keys if not (rr.flags & 1)]) == 2
            assert all(rr.algorithm == 13 and len(rr.key) == 64 for rr in rolled_keys)
            anchor = directory / "anchor.key"
            anchor.write_text(f"{ORIGIN} IN DNSKEY {ksks[0].to_text()}\n")
            delv_anchor = directory / "delv.trust"
            write_delv_anchor(delv_anchor, ORIGIN, ksks[0])
            unbound_config = directory / "unbound.conf"
            write_unbound_config(unbound_config, dns_port, ORIGIN, ksks[0])
            assert_drill(dns_port, anchor, "www.example.test", "A", 13)
            assert_drill(dns_port, anchor, "no.such.example.test", "A", 13)
            assert_delv(dns_port, delv_anchor, "www.example.test", "A", "example.test", 13)
            assert_delv(dns_port, delv_anchor, "example.test", "DNSKEY", "example.test", 13)
            assert_unbound(unbound_config, "www.example.test", "A")
            assert_unbound(unbound_config, "example.test", "DNSKEY")
            wide_anchor = directory / "wide.key"
            wide_anchor.write_text(f"{WIDE} IN DNSKEY {wide_ksks[0].to_text()}\n")
            wide_delv = directory / "wide.trust"
            write_delv_anchor(wide_delv, WIDE, wide_ksks[0])
            wide_unbound = directory / "wide-unbound.conf"
            write_unbound_config(wide_unbound, dns_port, WIDE, wide_ksks[0])
            assert_drill(dns_port, wide_anchor, "wide.test", "A", 14)
            assert_delv(dns_port, wide_delv, "wide.test", "A", "wide.test", 14)
            assert_unbound(wide_unbound, "wide.test", "A")
            check_overrides(db_path, dns_port, unsigned)
            print("live test ok")
            print("zsk pre-publish observed:", rolled)
        except Exception:
            log_file.flush()
            print(log_path.read_text()[-4000:], file=sys.stderr)
            raise
        finally:
            proxy.terminate()
            try:
                proxy.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proxy.kill()
            httpd.shutdown()
            unsigned.stop()
            log_file.close()


if __name__ == "__main__":
    main()
