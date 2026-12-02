import base64

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import pytest

from ity.errors import ItyError
from ity.keys import decode_public, dnskey_rdata, ds_sha256, generate_p256, key_tag
from ity.names import canonical_ip, canonical_zone, check_token


def test_generate_p256_round_trip():
    private_b64, public_b64 = generate_p256()
    private = base64.b64decode(private_b64)
    public = decode_public(public_b64)
    assert len(private) == 32
    assert len(public) == 64


def test_ds_matches_dnspython():
    _private_b64, public_b64 = generate_p256()
    public = decode_public(public_b64)
    tag, digest = ds_sha256("example.com.", 257, public)
    rdata = dnskey_rdata(257, public)
    assert key_tag(rdata) == tag
    dnskey = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.DNSKEY, rdata, 0, len(rdata))
    ds = dns.dnssec.make_ds(dns.name.from_text("example.com."), dnskey, "SHA256")
    assert ds.key_tag == tag
    assert ds.digest.hex() == digest
    assert ds.algorithm == 13
    assert ds.digest_type == 2


def test_names_and_tokens():
    assert canonical_zone("Example.COM") == "example.com."
    assert canonical_ip("2001:db8::1") == "2001:db8::1"
    with pytest.raises(ItyError):
        canonical_zone("not a zone")
    with pytest.raises(ItyError):
        check_token('bad"token')
    with pytest.raises(ItyError):
        check_token("short")
