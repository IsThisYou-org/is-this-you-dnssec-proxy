#!/usr/bin/env python3
"""Built-in Knot secondary: transfer, signed answers, NOTIFY, and reload."""

from __future__ import annotations

import base64
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from wsgiref.simple_server import make_server

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.query
import dns.rcode
import dns.rdatatype
import dns.tsigkeyring

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "head"))
sys.path.insert(0, str(ROOT / "tests" / "functional"))

from ity.app import make_application
from ity.cli import main as admin_main
from ity.store import Store
from live_test import make_certs, wait_until

ORIGIN = "example.test"
WWW = dns.name.from_text("www.example.test.")
TOKEN = "token-copy"
SECRET = base64.b64encode(b"secret-value-for-local-copy-tests").decode("ascii")
IMAGE = os.environ.get("ITY_PROXY_IMAGE", "ity-proxy:ci")


def docker_bin():
    if shutil.which("docker") and subprocess.run(["docker", "info"], check=False, capture_output=True).returncode == 0:
        return ["docker"]
    return ["sudo", "docker"]


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def write_zone(path: Path, serial: int, address: str) -> None:
    path.write_text(f"$TTL 60\n"
                    f"@ IN SOA ns.example.test. hostmaster.example.test. {serial} 60 30 600 60\n"
                    f"@ IN NS ns.example.test.\n"
                    f"ns IN A 192.0.2.53\n"
                    f"www IN A {address}\n")


class Primary:

    def __init__(self, directory: Path, tsig: bool):
        self.directory = directory
        self.tsig = tsig
        self.port = free_port()
        self.serial = 1
        self.address = "192.0.2.80"
        self.rundir = directory / "primary-run"
        self.storage = directory / "primary-data"
        self.rundir.mkdir()
        self.storage.mkdir()
        self.zone_path = directory / "example.test.zone"
        self.conf_path = directory / "primary.conf"
        self.proc = None
        self.write_conf()

    def write_conf(self) -> None:
        write_zone(self.zone_path, self.serial, self.address)
        key_block = ""
        acl_key = ""
        if self.tsig:
            key_block = (f"key:\n"
                         f"  - id: xfer.example\n"
                         f"    algorithm: hmac-sha256\n"
                         f"    secret: {SECRET}\n\n")
            acl_key = "    key: xfer.example\n"
        self.conf_path.write_text(f"server:\n"
                                  f"    listen: 127.0.0.1@{self.port}\n"
                                  f"    rundir: \"{self.rundir}\"\n"
                                  f"    automatic-acl: off\n"
                                  f"\n"
                                  f"{key_block}"
                                  f"database:\n"
                                  f"    storage: \"{self.storage}\"\n"
                                  f"\n"
                                  f"acl:\n"
                                  f"  - id: xfr\n"
                                  f"    address: 127.0.0.1\n"
                                  f"{acl_key}"
                                  f"    action: transfer\n"
                                  f"\n"
                                  f"zone:\n"
                                  f"  - domain: {ORIGIN}\n"
                                  f"    file: \"{self.zone_path}\"\n"
                                  f"    acl: xfr\n")

    def start(self) -> None:
        self.proc = subprocess.Popen(["knotd", "-c", str(self.conf_path)],
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        wait_until(self.soa_ready, timeout=10)

    def soa_ready(self):
        message = dns.message.make_query(ORIGIN, dns.rdatatype.SOA)
        response = dns.query.udp(message, "127.0.0.1", port=self.port, timeout=1)
        return response.rcode() == dns.rcode.NOERROR and response.answer

    def bump(self, address: str) -> None:
        self.serial += 1
        self.address = address
        write_zone(self.zone_path, self.serial, address)
        subprocess.run(["knotc", "-c", str(self.conf_path), "zone-reload", ORIGIN], check=True, capture_output=True)

    def stop(self) -> None:
        if self.proc is None:
            return
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.proc = None


def query_proxy(port, name, rdtype, tcp=False):
    message = dns.message.make_query(name, rdtype)
    message.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)
    if tcp:
        return dns.query.tcp(message, "127.0.0.1", port=port, timeout=3)
    return dns.query.udp(message, "127.0.0.1", port=port, timeout=3)


def parse_reply(data, keyring, request_mac):
    try:
        return dns.message.from_wire(data, keyring=keyring, request_mac=request_mac)
    except dns.exception.FormError:
        return dns.message.from_wire(data)


def send_notify(port, source, tsig: bool, tcp=False):
    message = dns.message.make_query(ORIGIN, dns.rdatatype.SOA)
    message.set_opcode(dns.opcode.NOTIFY)
    message.flags |= dns.flags.AA
    keyring = None
    if tsig:
        keyring = dns.tsigkeyring.from_text({"xfer.example.": SECRET})
        message.use_tsig(keyring, keyname="xfer.example.")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    sock.bind((source, 0))
    sock.settimeout(3)
    try:
        wire = message.to_wire()
        request_mac = message.mac if tsig else b""
        if tcp:
            sock.connect(("127.0.0.1", port))
            sock.sendall(len(wire).to_bytes(2, "big") + wire)
            header = sock.recv(2)
            size = int.from_bytes(header, "big")
            body = b""
            while len(body) < size:
                chunk = sock.recv(size - len(body))
                if not chunk:
                    break
                body += chunk
            return parse_reply(body, keyring, request_mac)
        sock.sendto(wire, ("127.0.0.1", port))
        data, _peer = sock.recvfrom(65535)
        return parse_reply(data, keyring, request_mac)
    finally:
        sock.close()


def knotc_in(container, *args):
    return subprocess.run(docker_bin() +
                          ["exec", container, "/usr/sbin/knotc", "-c", "/dev/shm/knot/knot.conf", *args],
                          check=False,
                          capture_output=True,
                          text=True)


def run_case(tsig: bool) -> None:
    with tempfile.TemporaryDirectory(prefix="ity-copy-", ignore_cleanup_errors=True) as tmp:
        directory = Path(tmp)
        token_path = directory / "ity_token"
        token_path.write_text(TOKEN + "\n")
        token_path.chmod(0o400)
        ca_path, cert_path, key_path = make_certs(directory)
        db_path = directory / "ity.sqlite"
        primary = Primary(directory, tsig)
        primary.start()
        proxy_port = free_port()
        container = f"ity-copy-{os.getpid()}-{'tsig' if tsig else 'ip'}"
        data_dir = directory / "proxy-data"
        data_dir.mkdir()
        try:
            assert admin_main(["--db", str(db_path), "proxy", "add", "127.0.0.1", TOKEN]) == 0
            assert admin_main(["--db", str(db_path), "zone", "add", ORIGIN]) == 0
            assert admin_main(
                ["--db", str(db_path), "proxy", "upstream", "add", "127.0.0.1", "127.0.0.1",
                 str(primary.port)]) == 0
            assert admin_main(["--db", str(db_path), "proxy", "local-copy", "127.0.0.1", "on"]) == 0
            if tsig:
                assert admin_main(["--db", str(db_path), "tsig", "add", "xfer.example", "hmac-sha256", SECRET]) == 0
                assert admin_main(["--db", str(db_path), "proxy", "tsig", "127.0.0.1", "xfer.example"]) == 0
            assert admin_main(["--db", str(db_path), "keys", "generate", ORIGIN]) == 0
            store = Store(str(db_path))
            _generation, _updated, document = store.snapshot("127.0.0.1")
            assert document["zones"][0]["local_copy"] is True
            if tsig:
                assert document["zones"][0]["tsig"]["algorithm"] == "hmac-sha256"
            else:
                assert "tsig" not in document["zones"][0]
            app = make_application(store, None)
            httpd = make_server("127.0.0.1", 0, app)
            https_port = httpd.server_address[1]
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert_path, key_path)
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            subprocess.run(docker_bin() + ["rm", "-f", container], check=False, capture_output=True)
            run = docker_bin() + [
                "run", "-d", "--name", container, "--read-only", "--network", "host", "-v", f"{data_dir}:/opt/data",
                "--mount", f"type=bind,src={token_path},dst=/run/secrets/ity_token,readonly", "--mount",
                f"type=bind,src={ca_path},dst=/run/ity-ca.pem,readonly", "-e",
                f"ITY_CONFIG_URL=https://127.0.0.1:{https_port}/v1/config", "-e", "ITY_CA_FILE=/run/ity-ca.pem", "-e",
                "ITY_POLL_SECONDS=1", "-e", "ITY_LISTEN_ADDR=127.0.0.1", "-e", f"ITY_LISTEN_PORT={proxy_port}", "-e",
                "SYSLOG_STDOUT=Y", IMAGE
            ]
            started = subprocess.run(run, check=False, capture_output=True, text=True)
            if started.returncode != 0:
                raise AssertionError(started.stderr)

            def signed_www(address):
                response = query_proxy(proxy_port, WWW, dns.rdatatype.A)
                if response.rcode() != dns.rcode.NOERROR or not response.answer:
                    return False
                answers = [rr for rrset in response.answer if rrset.rdtype == dns.rdatatype.A for rr in rrset]
                signatures = [rrset for rrset in response.answer if rrset.rdtype == dns.rdatatype.RRSIG]
                return bool(answers) and answers[0].address == address and signatures

            try:
                wait_until(lambda: signed_www("192.0.2.80"), timeout=50)
            except AssertionError:
                logs = subprocess.run(docker_bin() + ["logs", container], check=False, capture_output=True, text=True)
                try:
                    response = query_proxy(proxy_port, WWW, dns.rdatatype.A)
                    detail = response.to_text()
                except Exception as exc:  # noqa: BLE001 - the proxy may still be loading
                    detail = repr(exc)
                raise AssertionError(detail + "\n" + logs.stdout + logs.stderr) from None
            status = knotc_in(container, "zone-status", ORIGIN)
            if status.returncode != 0:
                logs = subprocess.run(docker_bin() + ["logs", container], check=False, capture_output=True, text=True)
                raise AssertionError(status.stderr + logs.stdout + logs.stderr)

            primary.bump("192.0.2.81")
            notify = send_notify(proxy_port, "127.0.0.1", tsig)
            assert notify.rcode() == dns.rcode.NOERROR
            wait_until(lambda: signed_www("192.0.2.81"), timeout=20)

            refused = send_notify(proxy_port, "127.0.0.2", tsig)
            assert refused.rcode() == dns.rcode.REFUSED
            refused_tcp = send_notify(proxy_port, "127.0.0.2", tsig, tcp=True)
            assert refused_tcp.rcode() == dns.rcode.REFUSED
            notify_tcp = send_notify(proxy_port, "127.0.0.1", tsig, tcp=True)
            assert notify_tcp.rcode() == dns.rcode.NOERROR

            assert admin_main(["--db", str(db_path), "proxy", "local-copy", "127.0.0.1", "off"]) == 0

            def zone_removed():
                current = knotc_in(container, "zone-status", ORIGIN)
                return current.returncode != 0

            wait_until(zone_removed, timeout=20)
            wait_until(lambda: signed_www("192.0.2.81"), timeout=20)
            httpd.shutdown()
        finally:
            subprocess.run(docker_bin() + ["rm", "-f", container], check=False, capture_output=True)
            subprocess.run(["sudo", "chown", "-R", f"{os.getuid()}:{os.getgid()}",
                            str(data_dir)],
                           check=False,
                           capture_output=True)
            primary.stop()


def main():
    missing = [name for name in ("knotd", "knotc") if shutil.which(name) is None]
    if missing:
        raise SystemExit("missing " + ", ".join(missing))
    inspect = subprocess.run(docker_bin() + ["image", "inspect", IMAGE], check=False, capture_output=True)
    if inspect.returncode != 0:
        raise SystemExit(f"build the proxy image first: {IMAGE}")
    run_case(False)
    run_case(True)
    print("local copy test ok")


if __name__ == "__main__":
    main()
