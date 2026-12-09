import base64
import datetime

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from ity.errors import ItyError
from ity.keys import (
    DEFAULT_ALGORITHM,
    decode_public,
    dnskey_rdata,
    ds_records,
    generate_key,
    key_tag,
    require_algorithm,
)
from ity.names import canonical_ip, canonical_zone, check_token

# RFC 6605 section 6.2, ECDSA P-384.
RFC_PRIVATE_B64 = "WURgWHCcYIYUPWgeLmiPY2DJJk02vgrmTfitxgqcL4vwW7BOrbawVmVe0d9V94SR"
RFC_PUBLIC_B64 = ("xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1"
                  "w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8"
                  "/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40")
RFC_SIG_B64 = ("/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP"
               "95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz"
               "WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm")
RFC_DS_SHA384 = ("72d7b62976ce06438e9c0bf319013cf801f09ecc84b8"
                 "d7e9495f27e305c6a9b0563a9b5f4d288405c3008a94"
                 "6df983d6")
# 2010-08-20T00:00:00Z, inside the example RRSIG validity.
RFC_NOW = datetime.datetime(2010, 8, 20, tzinfo=datetime.UTC).timestamp()


def test_default_algorithm_is_p256():
    assert DEFAULT_ALGORITHM == 13
    algorithm = require_algorithm(DEFAULT_ALGORITHM)
    assert algorithm.number == 13
    assert algorithm.scalar_octets == 32
    assert algorithm.public_octets == 64
    assert algorithm.signature_octets == 64
    assert [(item.number, item.name) for item in algorithm.digests] == [(2, "SHA-256"), (4, "SHA-384")]
    p384 = require_algorithm(14)
    assert p384.scalar_octets == 48
    assert p384.public_octets == 96
    assert [(item.number, item.name) for item in p384.digests] == [(2, "SHA-256"), (4, "SHA-384")]
    for bad in (0, 8, 12, 15, True, "13"):
        with pytest.raises(ItyError, match="13 or 14"):
            require_algorithm(bad)


def test_generate_key_round_trip():
    private_b64, public_b64 = generate_key()
    assert len(base64.b64decode(private_b64)) == 32
    assert len(decode_public(public_b64)) == 64
    for number, width in ((13, 32), (14, 48)):
        private_b64, public_b64 = generate_key(number)
        assert len(base64.b64decode(private_b64)) == width
        assert len(decode_public(public_b64, number)) == width * 2


def test_sign_and_validate_each_algorithm():
    owner = dns.name.from_text("example.com.")
    for number in (13, 14):
        algorithm = require_algorithm(number)
        private_b64, public_b64 = generate_key(number)
        private = base64.b64decode(private_b64)
        public = decode_public(public_b64, number)
        wire = dnskey_rdata(256, public, number)
        dnskey = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.DNSKEY, wire, 0, len(wire))
        signing_key = ec.derive_private_key(int.from_bytes(private, "big"), algorithm.curve)
        rrset = dns.rrset.from_text("www.example.com.", 300, "IN", "A", "192.0.2.1")
        rrsig = dns.dnssec.sign(rrset, signing_key, owner, dnskey, lifetime=3600, verify=True)
        assert rrsig.algorithm == number
        assert len(rrsig.signature) == algorithm.signature_octets
        dns.dnssec.validate(
            rrset,
            dns.rrset.from_rdata(rrset.name, 300, rrsig),
            {owner: dns.rrset.from_rdata(owner, 300, dnskey)},
        )


def test_ds_matches_dnspython():
    _private_b64, public_b64 = generate_key()
    public = decode_public(public_b64)
    records = ds_records("example.com.", 257, public)
    assert [record.digest_type for record in records] == [2, 4]
    rdata = dnskey_rdata(257, public)
    assert key_tag(rdata) == records[0].key_tag == records[1].key_tag
    dnskey = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.DNSKEY, rdata, 0, len(rdata))
    for record, name in zip(records, ("SHA256", "SHA384"), strict=True):
        ds = dns.dnssec.make_ds(dns.name.from_text("example.com."), dnskey, name)
        assert ds.key_tag == record.key_tag
        assert ds.digest.hex() == record.digest
        assert ds.algorithm == 13
        assert ds.digest_type == record.digest_type
    assert len(records[0].digest) == 64
    assert len(records[1].digest) == 96


def test_rfc6605_p384_vector():
    private = base64.b64decode(RFC_PRIVATE_B64)
    public = decode_public(RFC_PUBLIC_B64, 14)
    assert len(private) == 48
    assert public == base64.b64decode(RFC_PUBLIC_B64)
    derived = ec.derive_private_key(int.from_bytes(private, "big"), require_algorithm(14).curve)
    numbers = derived.public_key().public_numbers()
    again = numbers.x.to_bytes(48, "big") + numbers.y.to_bytes(48, "big")
    assert again == public

    records = ds_records("example.net.", 257, public, 14)
    assert records[0].key_tag == 10771
    assert records[0].digest_type == 2
    assert records[1].digest_type == 4
    assert records[1].digest == RFC_DS_SHA384

    owner = dns.name.from_text("example.net.")
    dnskey = dns.rrset.from_text(owner, 3600, "IN", "DNSKEY", "257 3 14 " + RFC_PUBLIC_B64)
    address = dns.rrset.from_text("www.example.net.", 3600, "IN", "A", "192.0.2.1")
    signature = dns.rrset.from_text(
        "www.example.net.",
        3600,
        "IN",
        "RRSIG",
        "A 14 3 3600 20100909102025 20100812102025 10771 example.net. " + RFC_SIG_B64,
    )
    assert signature[0].algorithm == 14
    assert len(signature[0].signature) == 96
    dns.dnssec.validate(address, signature, {owner: dnskey}, now=RFC_NOW)


def test_names_and_tokens():
    assert canonical_zone("Example.COM") == "example.com."
    assert canonical_ip("2001:db8::1") == "2001:db8::1"
    with pytest.raises(ItyError):
        canonical_zone("not a zone")
    with pytest.raises(ItyError):
        check_token('bad"token')
    with pytest.raises(ItyError):
        check_token("short")
