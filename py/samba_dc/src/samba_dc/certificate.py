"""A declared user's smart-card certificate: checked, then turned into the mapping the KDC reads.

The reconciler reads every certificate on each run, before it plans. A certificate that fails a
check is reported, and that user is left as it is: no mapping and no flag is written for them.
Every other change in the run still applies, so a disabled account is still disabled (plan.py).

The mapping is X509:<I>issuer<SR>serial, which pins one issued certificate:
  <I>       the issuer's RDNs in the certificate's own (DER) order, joined with commas, for example
            DC=com,DC=example,CN=Root. The KDC reverses the order (reverse_dn, source4/kdc/db-glue.c)
            and compares the result with hx509's rendering of the issuer (match_name,
            third_party/heimdal/kdc/pkinit.c). hx509 escapes some characters, and reverse_dn splits
            on commas and does not honour escapes, so a value with one of them is refused (U9).
  <SR>      the serial's DER content bytes, in reverse order, as upper-case hex (db-glue.c, tag SR).

cryptography is imported here and nowhere else. The reconciler's interpreter has it
(lib/reconciler.nix), and cli.py imports this module only when a declared user names a certificate.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from samba_dc.config import Config

# Module policy. The KDC does not check the size: it accepts RSA identity keys only in this build.
KEY_MINIMUM_BITS = 2048
# Microsoft's UPN SAN, its smart-card logon extended key usage, and the object SID extension.
UPN_OID = ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")
SMARTCARD_LOGON_OID = ObjectIdentifier("1.3.6.1.4.1.311.20.2.2")
OBJECT_SID_OID = ObjectIdentifier("1.3.6.1.4.1.311.25.2")

# The attribute names hx509 prints (third_party/heimdal/lib/hx509/name.c, table `no`).
HX509_NAMES = {
    NameOID.COUNTRY_NAME: "C",
    NameOID.COMMON_NAME: "CN",
    NameOID.DOMAIN_COMPONENT: "DC",
    NameOID.LOCALITY_NAME: "L",
    NameOID.ORGANIZATION_NAME: "O",
    NameOID.ORGANIZATIONAL_UNIT_NAME: "OU",
    NameOID.STATE_OR_PROVINCE_NAME: "S",
}
# Characters that hx509 escapes (quote.py: , = + < > # ;) and the quote and backslash it leaves
# alone. A value holding any of them cannot be written so that the KDC reads it back unchanged.
UNWRITABLE = frozenset(',=+<>#;"\\')


class CertificateError(ValueError):
    """A certificate is refused. The message says which check failed, and the caller adds the path."""


@dataclass(frozen=True)
class UserCertificate:
    """A certificate that passed every check. `mapping` is the altSecurityIdentities value."""

    mapping: str


def issuer_mapping(issuer: x509.Name) -> str:
    """The <I> part: each RDN in DER order, as hx509 prints it, joined with commas."""
    parts: list[str] = []
    for rdn in issuer.rdns:
        attributes = list(rdn)
        if len(attributes) != 1:
            raise CertificateError(
                "has a multi-valued issuer name, which the mapping cannot write"
            )
        attribute = attributes[0]
        name = HX509_NAMES.get(attribute.oid)
        if name is None:
            raise CertificateError(
                f"has the issuer attribute {attribute.oid.dotted_string}, which the mapping cannot write"
            )
        value = attribute.value
        if not isinstance(value, str) or not _writable(value):
            raise CertificateError(
                f"has the issuer value {value!r}, which the mapping cannot write unchanged"
            )
        parts.append(f"{name}={value}")
    return ",".join(parts)


def _writable(value: str) -> bool:
    """A value hx509 prints unchanged: printable ASCII, with no leading or trailing space and
    none of the characters in UNWRITABLE."""
    return (
        bool(value)
        and value.isascii()
        and value.isprintable()
        and value == value.strip()
        and not (UNWRITABLE & set(value))
    )


def serial_mapping(serial: int) -> str:
    """The <SR> part: the serial's DER content bytes, reversed, as upper-case hex."""
    raw = serial.to_bytes((serial.bit_length() + 8) // 8, "big", signed=True)
    return raw[::-1].hex().upper()


def mapping_value(cert: x509.Certificate) -> str:
    """The altSecurityIdentities value that pins this certificate."""
    return (
        f"X509:<I>{issuer_mapping(cert.issuer)}<SR>{serial_mapping(cert.serial_number)}"
    )


def read_user_certificate(
    path: Path,
    upn: str,
    now: datetime.datetime,
    crl: x509.CertificateRevocationList | None,
) -> UserCertificate:
    """Read and check one user's certificate (U1 to U9). Raises CertificateError on a refusal.

    `upn` is the UPN the certificate must carry: `<login>@<REALM>`, or `<login>@<upnSuffix>`
    with a declared suffix. It is compared without case, as AD compares UPNs. `crl` is the
    revocation list the KDC reads, or None when none is
    configured.
    """
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise CertificateError(f"cannot be read: {exc.strerror}") from exc
    try:
        cert = x509.load_pem_x509_certificate(data)
    except ValueError as exc:
        raise CertificateError("is not a certificate") from exc  # U1

    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:  # U2
        raise CertificateError("is not valid now")

    key = cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < KEY_MINIMUM_BITS:  # U3
        raise CertificateError(f"is not an RSA key of at least {KEY_MINIMUM_BITS} bits")

    if not _has_smartcard_usages(cert):  # U4
        raise CertificateError(
            "lacks the clientAuth or smart-card logon extended key usage"
        )

    expected = upn
    found = _upns(cert)
    if [name.lower() for name in found] != [expected.lower()]:  # U5
        shown = ", ".join(found) if found else "none"
        raise CertificateError(f"UPN is {shown}, expected {expected}")

    if _is_ca(cert):  # U6
        raise CertificateError("is a CA certificate")

    if any(extension.oid == OBJECT_SID_OID for extension in cert.extensions):  # U7
        raise CertificateError(
            "carries the object SID extension (1.3.6.1.4.1.311.25.2), which binds it to the account "
            "without a mapping, so replacing it would not revoke it"
        )

    if crl is not None and crl.issuer != cert.issuer:  # U8
        raise CertificateError(
            "is not covered by revocationList, which is issued by another name, so the KDC would "
            "refuse every logon with it"
        )

    return UserCertificate(mapping=mapping_value(cert))  # U9 is in issuer_mapping


def read_all(
    config: Config, now: datetime.datetime
) -> tuple[dict[str, str], list[str]]:
    """The mapping for each user whose certificate passes, and a message for each refusal.

    Only the users that name a certificate are read. A user missing from the mapping is one whose
    certificate was refused, and plan.py leaves that user's mapping and flag as they are.
    """
    mappings: dict[str, str] = {}
    errors: list[str] = []
    if config.pkinit is None:
        return mappings, errors

    crl: x509.CertificateRevocationList | None = None
    if config.pkinit.revocation_list is not None:
        path = config.pkinit.revocation_list
        try:
            crl = x509.load_pem_x509_crl(Path(path).read_bytes())
        except (OSError, ValueError):
            return {}, [
                f"pkinit.revocationList {path} is not a certificate revocation list"
            ]

    for user in config.users:
        if user.certificate_file is None:
            continue
        try:
            certificate = read_user_certificate(
                Path(user.certificate_file),
                config.upn(user.name) or f"{user.name}@{config.pkinit.realm.upper()}",
                now,
                crl,
            )
        except CertificateError as exc:
            errors.append(
                f"users.{user.name}.certificateFile {user.certificate_file}: {exc}"
            )
        else:
            mappings[user.name] = certificate.mapping
    return mappings, errors


def _has_smartcard_usages(cert: x509.Certificate) -> bool:
    try:
        usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False
    return ExtendedKeyUsageOID.CLIENT_AUTH in usages and SMARTCARD_LOGON_OID in usages


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        constraints = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound:
        return False
    return constraints.ca


def _upns(cert: x509.Certificate) -> list[str]:
    """Every UPN in the certificate's subject alternative names."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [
        _der_utf8(other.value)
        for other in san.get_values_for_type(x509.OtherName)
        if other.type_id == UPN_OID
    ]


def _der_utf8(der: bytes) -> str:
    """The text of a DER UTF8String. A UPN SAN holds one, and nothing else is read."""
    if len(der) < 2 or der[0] != 0x0C:
        raise CertificateError("has a UPN that is not a UTF8String")
    length = der[1]
    start = 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(der[2 : 2 + count], "big")
        start = 2 + count
    if start + length != len(der):
        raise CertificateError("has a UPN with a bad length")
    try:
        return der[start:].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CertificateError("has a UPN that is not UTF-8") from exc
