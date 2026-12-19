# samba-dc-pkinit-check: the KDC's PKINIT files, checked before the DC starts.
#
#   samba-dc-pkinit-check [--owner NAME] KDC_CERT KDC_KEY CA_FILE [CRL]
#
# It refuses a fault that is in effect now: one that would leave PKINIT off (Heimdal loads a bad
# identity silently, and the KDC starts anyway) or that would fail PKINIT for every client. It
# warns about a fault that is not yet in effect and will be. Every failure is printed, with the
# option and the path, and the exit status is 1 when a refusal fired. Warnings do not change it.
# No key is printed.
#
# --owner NAME is the user the key must belong to. The DC runs the check as root. The tests pass
# the owner of the files they make, because a build runs as an unprivileged user.
#
# The 2048-bit floor, the digitalSignature rule and the KPKdc rule are module policy, not KDC
# rules. The KDC only warns about a missing KPKdc EKU (third_party/heimdal/kdc/pkinit.c), but a
# Heimdal client refuses a KDC certificate without it by default (third_party/heimdal/lib/krb5/pkinit.c).

owner=root
if [ "${1:-}" = "--owner" ]; then
  if [ "$#" -lt 2 ]; then
    echo "samba-dc-pkinit-check: --owner needs a name" >&2
    exit 2
  fi
  owner=$2
  shift 2
fi
if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
  echo "usage: samba-dc-pkinit-check [--owner NAME] KDC_CERT KDC_KEY CA_FILE [CRL]" >&2
  exit 2
fi
kdc_cert=$1
kdc_key=$2
ca_file=$3
crl=${4:-}

failed=0

# refuse OPTION PATH REASON: print a refusal, and fail the check.
refuse() {
  echo "samba-nix: pkinit: $1 $2: $3" >&2
  failed=1
}

# warn OPTION PATH REASON: print a warning. It does not change the exit status.
warn() {
  echo "samba-nix: pkinit: warning: $1 $2: $3" >&2
}

# usable OPTION PATH: the file is present, not empty and readable. Otherwise it is refused here.
usable() {
  if [ ! -s "$2" ]; then
    refuse "$1" "$2" "is missing or empty"
    return 1
  fi
  if [ ! -r "$2" ]; then
    refuse "$1" "$2" "is not readable"
    return 1
  fi
  return 0
}

# The KDC key: owned and moded as the DC needs, unencrypted, RSA, at least 2048 bits, and the
# key of the KDC certificate.
key_ok=0
key_pub=""
if usable kdcKey "$kdc_key"; then
  found=$(stat -c '%a %U' "$kdc_key")
  if [ "$found" != "600 $owner" ]; then
    refuse kdcKey "$kdc_key" "must be mode 0600 owned by $owner, found $found"
  fi
  if key_pub=$(openssl pkey -in "$kdc_key" -pubout </dev/null 2>/dev/null); then
    key_ok=1
  else
    refuse kdcKey "$kdc_key" "is not an unencrypted private key (encrypted keys are refused)"
  fi
fi

if [ "$key_ok" = 1 ]; then
  key_text=$(printf '%s\n' "$key_pub" | openssl pkey -pubin -noout -text 2>/dev/null) || key_text=""
  if ! grep -q 'Modulus:' <<<"$key_text"; then
    refuse kdcKey "$kdc_key" "is not RSA (this build accepts only RSA identity keys)"
  else
    bits=$(sed -n 's/^ *Public-Key: (\([0-9]*\) bit)$/\1/p' <<<"$key_text" | head -n 1)
    if [ "${bits:-0}" -lt 2048 ]; then
      refuse kdcKey "$kdc_key" "is an RSA key of ${bits:-0} bits; 2048 is the minimum (module policy)"
    fi
  fi
fi

# The KDC certificate: a parseable, non-CA leaf with the KDC key usages and the KPKdc EKU.
cert_ok=0
cert_pub=""
if usable kdcCertificate "$kdc_cert"; then
  if cert_pub=$(openssl x509 -in "$kdc_cert" -noout -pubkey 2>/dev/null); then
    cert_ok=1
  else
    refuse kdcCertificate "$kdc_cert" "is not a certificate"
  fi
fi

if [ "$cert_ok" = 1 ]; then
  if openssl x509 -in "$kdc_cert" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE'; then
    refuse kdcCertificate "$kdc_cert" "is a CA certificate"
  fi
  if ! openssl x509 -in "$kdc_cert" -noout -ext keyUsage 2>/dev/null | grep -q 'Digital Signature'; then
    refuse kdcCertificate "$kdc_cert" "has no digitalSignature key usage (module policy)"
  fi
  if ! openssl x509 -in "$kdc_cert" -noout -ext extendedKeyUsage 2>/dev/null |
    grep -Eq 'Signing KDC Response|1\.3\.6\.1\.5\.2\.3\.5'; then
    refuse kdcCertificate "$kdc_cert" "lacks the id-pkinit-KPKdc extended key usage (1.3.6.1.5.2.3.5)"
  fi
  if [ "$key_ok" = 1 ] && [ "$key_pub" != "$cert_pub" ]; then
    refuse kdcKey "$kdc_key" "does not match kdcCertificate"
  fi
  # Expired, or not yet valid, is refused in the chain check below, because the KDC certificate
  # then fails PKINIT for every client. A certificate that expires within 30 days is only warned.
  if openssl x509 -in "$kdc_cert" -noout -checkend 0 >/dev/null 2>&1 &&
    ! openssl x509 -in "$kdc_cert" -noout -checkend 2592000 >/dev/null 2>&1; then
    warn kdcCertificate "$kdc_cert" "expires within 30 days"
  fi
fi

# The trust anchors: the first certificate is a CA.
ca_ok=0
if usable caFile "$ca_file"; then
  if openssl x509 -in "$ca_file" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE'; then
    ca_ok=1
  else
    refuse caFile "$ca_file" "holds no CA certificate"
  fi
fi

# The chain, with the time checks on. When it fails only on time, the reason is the validity
# period; the chain itself is not wrong.
if [ "$cert_ok" = 1 ] && [ "$ca_ok" = 1 ]; then
  if ! openssl verify -CAfile "$ca_file" -untrusted "$kdc_cert" "$kdc_cert" >/dev/null 2>&1; then
    if openssl verify -no_check_time -CAfile "$ca_file" -untrusted "$kdc_cert" "$kdc_cert" >/dev/null 2>&1; then
      refuse kdcCertificate "$kdc_cert" "is outside its validity period now (a certificate in its chain has expired, or is not yet valid)"
    else
      refuse kdcCertificate "$kdc_cert" "does not chain to caFile"
    fi
  fi
fi

# The revocation list: a CRL, signed by a certificate in caFile, and past its nextUpdate only as a
# warning. Its issuer must also be the issuer of every user certificate; the reconciler checks that
# for each declared user (certificate.py, U8).
if [ -n "$crl" ] && usable revocationList "$crl"; then
  if ! openssl crl -in "$crl" -noout >/dev/null 2>&1; then
    refuse revocationList "$crl" "is not a certificate revocation list"
  elif [ "$ca_ok" = 1 ] && ! openssl crl -in "$crl" -CAfile "$ca_file" -noout >/dev/null 2>&1; then
    refuse revocationList "$crl" "is not signed by a certificate in caFile"
  fi
  next=$(openssl crl -in "$crl" -noout -nextupdate 2>/dev/null | cut -d= -f2-)
  if [ -n "$next" ] && due=$(date -d "$next" +%s 2>/dev/null) && [ "$due" -lt "$(date +%s)" ]; then
    warn revocationList "$crl" "nextUpdate has passed; a stale list may not revoke anything"
  fi
fi

exit "$failed"
