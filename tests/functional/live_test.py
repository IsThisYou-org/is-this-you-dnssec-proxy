#!/usr/bin/env python3
"""Run an unsigned authority, the head end and the proxy, then check signatures."""

from __future__ import annotations

import datetime
import ipaddress
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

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
from wsgiref.simple_server import make_server

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "head"))

from ity.app import make_application  # noqa: E402
from ity.cli import main as admin_main  # noqa: E402
from ity.store import Store  # noqa: E402

ORIGIN = dns.name.from_text("example.test.")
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
        self.udp.settimeout(0.2)
        self.tcp.settimeout(0.2)
        self._stop = threading.Event()
        self.soa = dns.rrset.from_text(
            ORIGIN, 86400, "IN", "SOA", "ns.example.test. hostmaster.example.test. 1 3600 600 86400 86400")

    def stop(self):
        self._stop.set()

    def run(self):
        while not self._stop.is_set():
            try:
                data, peer = self.udp.recvfrom(65535)
            except socket.timeout:
                data = None
            if data:
                self.udp.sendto(self.answer(data).to_wire(), peer)
            try:
                conn, _peer = self.tcp.accept()
            except socket.timeout:
                continue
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
            response.answer.append(
                dns.rrset.from_text(ORIGIN, 300, "IN", "DNSKEY", "256 3 13 " + ("AA" * 44)))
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
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ity-test-ca")])
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(
        ca_key.public_key()).serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(
            now + datetime.timedelta(days=2)).add_extension(x509.BasicConstraints(ca=True, path_length=None),
                                                            critical=True).sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])).issuer_name(ca_cert.subject).public_key(
            key.public_key()).serial_number(2).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(
                now + datetime.timedelta(days=2)).add_extension(
                    x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
                    critical=False).sign(ca_key, hashes.SHA256()))
    ca_path = directory / "ca.pem"
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()))
    return ca_path, cert_path, key_path


def query(port, name, rdtype, tcp=False, ednsflags=None):
    message = dns.message.make_query(name, rdtype)
    if ednsflags is not None:
        message.use_edns(edns=0, ednsflags=ednsflags, payload=1232)
    where = "127.0.0.1"
    if tcp:
        return dns.query.tcp(message, where, port=port, timeout=3)
    return dns.query.udp(message, where, port=port, timeout=3)


def dnskeys(port):
    response = query(port, ORIGIN, dns.rdatatype.DNSKEY, ednsflags=dns.flags.DO)
    return response.find_rrset(response.answer, ORIGIN, dns.rdataclass.IN, dns.rdatatype.DNSKEY)


def validate(rrset, sigset, keys):
    dns.dnssec.validate(rrset, sigset, {ORIGIN: keys})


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


def nsec_of(response, owner):
    rrset = response.find_rrset(response.authority, owner, dns.rdataclass.IN, dns.rdatatype.NSEC)
    return rrset[0]


def main():
    proxy_bin = ROOT / "proxy" / "ity-proxy"
    if not proxy_bin.is_file():
        raise SystemExit(f"build the proxy first: {proxy_bin}")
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
        assert admin_main(
            ["--db", str(db_path), "upstream", "add", "example.test", "127.0.0.1", str(unsigned.port)]) == 0
        assert admin_main(["--db", str(db_path), "keys", "generate", "example.test"]) == 0
        store = Store(str(db_path))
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
            assert ksks[0].algorithm == 13 and len(ksks[0].key) == 64
            response = query(dns_port, WWW, dns.rdatatype.A, ednsflags=dns.flags.DO)
            www = response.find_rrset(response.answer, WWW, dns.rdataclass.IN, dns.rdatatype.A)
            www_sig = response.find_rrset(response.answer, WWW, dns.rdataclass.IN, dns.rdatatype.RRSIG,
                                          dns.rdatatype.A)
            assert www.ttl == 300
            assert www_sig[0].key_tag == dns.dnssec.key_id(zsks[0])
            assert www_sig[0].expiration - www_sig[0].inception == 7200
            validate(www, www_sig, keys)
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
            nodata = query(dns_port, WWW, dns.rdatatype.TXT, ednsflags=dns.flags.DO)
            assert nodata.rcode() == dns.rcode.NOERROR and not nodata.answer
            nodata_nsec = nsec_of(nodata, WWW)
            nodata_types = nodata_nsec.to_text().split()[1:]
            assert "TXT" not in nodata_types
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
            referral = query(dns_port, dns.name.from_text("www.child.example.test."), dns.rdatatype.A,
                             ednsflags=dns.flags.DO)
            assert dns.flags.AA not in referral.flags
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
                sig = message.find_rrset(message.answer, WWW, dns.rdataclass.IN, dns.rdatatype.RRSIG,
                                         dns.rdatatype.A)
                return sig[0].key_tag != old_zsk

            assert wait_until(switched)
            assert len([rr for rr in dnskeys(dns_port) if not (rr.flags & 1)]) == 2
            anchor = directory / "anchor.key"
            anchor.write_text(f"{ORIGIN} IN DNSKEY {ksks[0].to_text()}\n")
            drill = subprocess.run(
                ["drill", "-S", "-k", str(anchor), "-p", str(dns_port), "www.example.test", "A", "@127.0.0.1"],
                check=False,
                capture_output=True,
                text=True,
            )
            if drill.returncode != 0 or "BOGUS" in drill.stdout.upper() or "BOGUS" in drill.stderr.upper():
                raise AssertionError(drill.stdout + drill.stderr)
            denial = subprocess.run(
                [
                    "drill", "-S", "-k",
                    str(anchor), "-p",
                    str(dns_port), "no.such.example.test", "A", "@127.0.0.1"
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            if denial.returncode != 0 or "BOGUS" in denial.stdout.upper() or "BOGUS" in denial.stderr.upper():
                raise AssertionError(denial.stdout + denial.stderr)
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
