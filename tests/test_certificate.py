"""The user certificate checks (U1 to U9) and the mapping string, over certificates made here.

The certificates are generated at test time with cryptography. No key is committed, and none is
written outside a temporary directory. Needs cryptography, which tests/reconciler-unit.nix provides.
"""

from __future__ import annotations

import datetime
import tempfile
import unittest
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier
from samba_dc.certificate import (
    CertificateError,
    issuer_mapping,
    mapping_value,
    read_all,
    read_user_certificate,
    serial_mapping,
)
from samba_dc.config import parse_config

REALM = "AD.EXAMPLE.COM"
NOW = datetime.datetime(2026, 12, 16, 12, 0, tzinfo=datetime.UTC)
UPN = ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")
SMARTCARD = ObjectIdentifier("1.3.6.1.4.1.311.20.2.2")
OBJECT_SID = ObjectIdentifier("1.3.6.1.4.1.311.25.2")


def der_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    assert len(raw) < 128
    return bytes([0x0C, len(raw)]) + raw


def issuer_name() -> x509.Name:
    """DC=com,DC=example,CN=Root, in the certificate's DER order (top-most RDN first)."""
    return x509.Name(
        [
            x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "com"),
            x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "example"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Root"),
        ]
    )


class Pki:
    """A root CA, and a way to issue user certificates from it."""

    def __init__(self) -> None:
        self.root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.root_name = issuer_name()
        self.root = self.build(
            subject=self.root_name,
            issuer=self.root_name,
            public_key=self.root_key.public_key(),
            signing_key=self.root_key,
            serial=1,
            not_before=NOW - datetime.timedelta(days=30),
            not_after=NOW + datetime.timedelta(days=3650),
            extensions=[
                (x509.BasicConstraints(ca=True, path_length=None), True),
                (
                    x509.KeyUsage(
                        digital_signature=False,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=True,
                        crl_sign=True,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    True,
                ),
            ],
        )

    @staticmethod
    def build(
        *,
        subject: x509.Name,
        issuer: x509.Name,
        public_key: rsa.RSAPublicKey | ec.EllipticCurvePublicKey,
        signing_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
        serial: int,
        not_before: datetime.datetime,
        not_after: datetime.datetime,
        extensions: list[tuple[x509.ExtensionType, bool]],
    ) -> x509.Certificate:
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(public_key)
            .serial_number(serial)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
        )
        for extension, critical in extensions:
            builder = builder.add_extension(extension, critical)
        return builder.sign(signing_key, hashes.SHA256())

    def user(
        self,
        login: str = "alice",
        *,
        upn: str | None = None,
        serial: int = 0x1234,
        key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | None = None,
        usages: list[ObjectIdentifier] | None = None,
        not_before: datetime.datetime = NOW - datetime.timedelta(days=1),
        not_after: datetime.datetime = NOW + datetime.timedelta(days=30),
        extra: list[tuple[x509.ExtensionType, bool]] | None = None,
        issuer: x509.Name | None = None,
        signing_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | None = None,
    ) -> x509.Certificate:
        if key is None:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if usages is None:
            usages = [ExtendedKeyUsageOID.CLIENT_AUTH, SMARTCARD]
        if upn is None:
            upn = f"{login}@{REALM}"
        names = [x509.OtherName(UPN, der_utf8(upn))] if upn else []
        extensions: list[tuple[x509.ExtensionType, bool]] = [
            (x509.BasicConstraints(ca=False, path_length=None), True),
            (
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                True,
            ),
            (x509.ExtendedKeyUsage(usages), False),
        ]
        if names:
            extensions.append((x509.SubjectAlternativeName(names), False))
        supplied = {type(extension) for extension, _ in extra or []}
        extensions = [item for item in extensions if type(item[0]) not in supplied]
        extensions.extend(extra or [])
        return self.build(
            subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, login)]),
            issuer=issuer or self.root_name,
            public_key=key.public_key(),
            signing_key=signing_key or self.root_key,
            serial=serial,
            not_before=not_before,
            not_after=not_after,
            extensions=extensions,
        )

    def crl(self, issuer: x509.Name | None = None) -> x509.CertificateRevocationList:
        return (
            x509.CertificateRevocationListBuilder()
            .issuer_name(issuer or self.root_name)
            .last_update(NOW - datetime.timedelta(days=1))
            .next_update(NOW + datetime.timedelta(days=30))
            .sign(self.root_key, hashes.SHA256())
        )


def write_pem(directory: Path, name: str, cert: x509.Certificate) -> Path:
    path = directory / name
    path.write_bytes(cert.public_bytes(Encoding.PEM))
    return path


class MappingStringTest(unittest.TestCase):
    def test_the_issuer_is_written_in_der_order(self) -> None:
        self.assertEqual(issuer_mapping(issuer_name()), "DC=com,DC=example,CN=Root")

    def test_the_serial_is_its_der_content_reversed(self) -> None:
        self.assertEqual(serial_mapping(0x0102), "0201")
        self.assertEqual(serial_mapping(0x1234), "3412")
        self.assertEqual(serial_mapping(0x80), "8000")
        self.assertEqual(serial_mapping(1), "01")

    def test_a_certificate_maps_to_its_issuer_and_serial(self) -> None:
        pki = Pki()
        cert = pki.user("alice", serial=0x1234)
        self.assertEqual(
            mapping_value(cert), "X509:<I>DC=com,DC=example,CN=Root<SR>3412"
        )

    def test_a_value_hx509_would_escape_is_refused(self) -> None:
        name = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example, Inc"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Root"),
            ]
        )
        with self.assertRaisesRegex(CertificateError, "cannot write unchanged"):
            issuer_mapping(name)

    def test_a_multi_valued_rdn_is_refused(self) -> None:
        name = x509.Name(
            [
                x509.RelativeDistinguishedName(
                    [
                        x509.NameAttribute(NameOID.COMMON_NAME, "Root"),
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example"),
                    ]
                ),
            ]
        )
        with self.assertRaisesRegex(CertificateError, "multi-valued"):
            issuer_mapping(name)

    def test_an_attribute_outside_the_list_is_refused(self) -> None:
        name = x509.Name(
            [x509.NameAttribute(NameOID.EMAIL_ADDRESS, "root@example.com")]
        )
        with self.assertRaisesRegex(CertificateError, "cannot write"):
            issuer_mapping(name)


class CertificateChecksTest(unittest.TestCase):
    def setUp(self) -> None:
        self.pki = Pki()
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name)

    def tearDown(self) -> None:
        self.directory.cleanup()

    def check(
        self,
        cert: x509.Certificate,
        *,
        login: str = "alice",
        crl: x509.CertificateRevocationList | None = None,
    ) -> str:
        path = write_pem(self.path, "user.pem", cert)
        return read_user_certificate(path, f"{login}@{REALM}", NOW, crl).mapping

    def refused(self, cert: x509.Certificate, message: str, **kwargs: Any) -> None:
        with self.assertRaisesRegex(CertificateError, message):
            self.check(cert, **kwargs)

    def test_a_good_certificate_is_accepted(self) -> None:
        self.assertEqual(
            self.check(self.pki.user("alice")),
            "X509:<I>DC=com,DC=example,CN=Root<SR>3412",
        )

    def test_the_upn_is_compared_without_case(self) -> None:
        self.check(self.pki.user("alice", upn="ALICE@ad.example.com"))

    def test_u1_a_file_that_is_not_a_certificate_is_refused(self) -> None:
        path = self.path / "junk.pem"
        path.write_text("not a certificate\n", encoding="utf-8")
        with self.assertRaisesRegex(CertificateError, "is not a certificate"):
            read_user_certificate(path, f"alice@{REALM}", NOW, None)

    def test_u1_a_missing_file_is_refused(self) -> None:
        with self.assertRaisesRegex(CertificateError, "cannot be read"):
            read_user_certificate(self.path / "absent.pem", f"alice@{REALM}", NOW, None)

    def test_u2_an_expired_certificate_is_refused(self) -> None:
        cert = self.pki.user(
            not_before=NOW - datetime.timedelta(days=60),
            not_after=NOW - datetime.timedelta(days=1),
        )
        self.refused(cert, "is not valid now")

    def test_u2_a_certificate_not_yet_valid_is_refused(self) -> None:
        cert = self.pki.user(not_before=NOW + datetime.timedelta(days=1))
        self.refused(cert, "is not valid now")

    def test_u3_an_ec_key_is_refused(self) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        self.refused(self.pki.user(key=key), "is not an RSA key of at least 2048 bits")

    def test_u3_a_1024_bit_key_is_refused(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        self.refused(self.pki.user(key=key), "is not an RSA key of at least 2048 bits")

    def test_u4_without_the_smartcard_logon_usage_is_refused(self) -> None:
        cert = self.pki.user(usages=[ExtendedKeyUsageOID.CLIENT_AUTH])
        self.refused(cert, "lacks the clientAuth or smart-card logon")

    def test_u4_without_any_usage_is_refused(self) -> None:
        cert = self.pki.user(usages=[ExtendedKeyUsageOID.SERVER_AUTH])
        self.refused(cert, "lacks the clientAuth or smart-card logon")

    def test_u5_a_upn_for_another_login_is_refused(self) -> None:
        cert = self.pki.user("alice", upn=f"bob@{REALM}")
        self.refused(cert, "UPN is bob@AD.EXAMPLE.COM, expected alice@AD.EXAMPLE.COM")

    def test_u5_a_certificate_without_a_upn_is_refused(self) -> None:
        cert = self.pki.user("alice", upn="")
        self.refused(cert, "UPN is none, expected alice@AD.EXAMPLE.COM")

    def test_u6_a_ca_certificate_is_refused(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = self.pki.user(
            extra=[(x509.BasicConstraints(ca=True, path_length=None), True)],
            key=key,
        )
        self.refused(cert, "is a CA certificate")

    def test_u7_the_object_sid_extension_is_refused(self) -> None:
        cert = self.pki.user(
            extra=[(x509.UnrecognizedExtension(OBJECT_SID, b"\x04\x00"), False)]
        )
        self.refused(cert, "object SID extension")

    def test_u8_a_crl_from_another_issuer_is_refused(self) -> None:
        other = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Other CA")])
        self.refused(
            self.pki.user(),
            "is not covered by revocationList",
            crl=self.pki.crl(issuer=other),
        )

    def test_u8_a_crl_from_the_issuer_covers_the_certificate(self) -> None:
        self.check(self.pki.user(), crl=self.pki.crl())


class ReadAllTest(unittest.TestCase):
    def test_a_refused_user_does_not_stop_the_others(self) -> None:
        pki = Pki()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            good = write_pem(root, "alice.pem", pki.user("alice"))
            expired = write_pem(
                root,
                "bob.pem",
                pki.user(
                    "bob",
                    not_before=NOW - datetime.timedelta(days=60),
                    not_after=NOW - datetime.timedelta(days=1),
                ),
            )
            data: dict[str, Any] = {
                "schema": 1,
                "baseDn": "DC=ad,DC=example,DC=com",
                "usersOu": "OU=Staff,DC=ad,DC=example,DC=com",
                "groups": [],
                "pkinit": {"realm": REALM},
                "users": [
                    {
                        "name": name,
                        "displayName": name,
                        "mail": f"{name}@example.com",
                        "uidNumber": 10001 + index,
                        "gidNumber": 10001 + index,
                        "loginShell": "/bin/bash",
                        "unixHome": f"/home/{name}",
                        "groups": [],
                        "disabled": False,
                        "certificateFile": str(path),
                    }
                    for index, (name, path) in enumerate(
                        [("alice", good), ("bob", expired)]
                    )
                ],
            }
            config = parse_config(data)
            mappings, errors = read_all(config, NOW)
        self.assertEqual(
            mappings, {"alice": "X509:<I>DC=com,DC=example,CN=Root<SR>3412"}
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("users.bob.certificateFile", errors[0])
        self.assertIn("is not valid now", errors[0])

    def test_with_a_upn_suffix_the_certificate_names_the_suffix(self) -> None:
        pki = Pki()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            suffixed = write_pem(
                root, "alice.pem", pki.user("alice", upn="alice@example.com")
            )
            realm = write_pem(root, "bob.pem", pki.user("bob"))
            data: dict[str, Any] = {
                "schema": 1,
                "baseDn": "DC=ad,DC=example,DC=com",
                "usersOu": "OU=Staff,DC=ad,DC=example,DC=com",
                "groups": [],
                "pkinit": {"realm": REALM},
                "upnSuffix": "example.com",
                "users": [
                    {
                        "name": name,
                        "displayName": name,
                        "mail": f"{name}@example.com",
                        "uidNumber": 10001 + index,
                        "gidNumber": 10001 + index,
                        "loginShell": "/bin/bash",
                        "unixHome": f"/home/{name}",
                        "groups": [],
                        "disabled": False,
                        "certificateFile": str(path),
                    }
                    for index, (name, path) in enumerate(
                        [("alice", suffixed), ("bob", realm)]
                    )
                ],
            }
            mappings, errors = read_all(parse_config(data), NOW)
        self.assertEqual(list(mappings), ["alice"])
        self.assertEqual(len(errors), 1)
        self.assertIn(f"UPN is bob@{REALM}, expected bob@example.com", errors[0])


if __name__ == "__main__":
    unittest.main()
