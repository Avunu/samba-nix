# Test-only PKI for server-pkinit. `init` runs on the DC at boot, and `revoke` runs when the test
# revokes revokeduser. Every key is made here, in /run (a tmpfs), so no key reaches the Nix store or the
# repository. The test copies the root CA and the client certificates and keys to the client through
# the test driver. The KDC key stays on the DC.
#
# The CA is one level: a root that signs the KDC and the users directly. The CRL is signed by that
# root, and it is the issuer of every user certificate (the reconciler's U8 check).

mode=${1:-init}
# The domain of the users' UPNs: the realm, or a test's UPN suffix (server-authentik's example.com).
upn_domain=${SAMBA_TEST_UPN_DOMAIN:-AD.EXAMPLE.COM}
dir=/run/samba-test-pkinit
ca="$dir/ca"
umask 077

# The openssl ca configuration. Every path is absolute, so the file does not depend on the cwd.
write_config() {
  cat > "$dir/openssl.cnf" <<CNF
[ ca ]
default_ca = test_ca

[ test_ca ]
dir = $ca
database = $ca/index.txt
new_certs_dir = $ca
serial = $ca/serial
crlnumber = $ca/crlnumber
default_md = sha256
default_days = 365
default_crl_days = 30
policy = policy_any
unique_subject = no
copy_extensions = none

[ policy_any ]
commonName = supplied

[ kdc_ext ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,1.3.6.1.5.2.3.5
# The PKINIT SAN (id-pkinit-san, 1.3.6.1.5.2.2) names krbtgt/AD.EXAMPLE.COM@AD.EXAMPLE.COM. Heimdal
# clients refuse a KDC certificate without it ("KDC has wrong realm name in the certificate"); MIT
# clients do not check it.
subjectAltName = DNS:dc1.ad.example.com,IP:198.51.100.10,otherName:1.3.6.1.5.2.2;SEQUENCE:kdc_princ

[ kdc_princ ]
realm = EXP:0,GeneralString:AD.EXAMPLE.COM
principalName = EXP:1,SEQUENCE:kdc_princ_name

[ kdc_princ_name ]
nameType = EXP:0,INTEGER:2
nameString = EXP:1,SEQUENCE:kdc_name_string

[ kdc_name_string ]
first = GeneralString:krbtgt
second = GeneralString:AD.EXAMPLE.COM

[ client_testuser ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth,1.3.6.1.4.1.311.20.2.2
subjectAltName = otherName:1.3.6.1.4.1.311.20.2.3;UTF8:testuser@$upn_domain

[ client_revokeduser ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth,1.3.6.1.4.1.311.20.2.2
subjectAltName = otherName:1.3.6.1.4.1.311.20.2.3;UTF8:revokeduser@$upn_domain

[ client_outsider ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth,1.3.6.1.4.1.311.20.2.2
subjectAltName = otherName:1.3.6.1.4.1.311.20.2.3;UTF8:outsider@$upn_domain
CNF
}

# issue NAME CN EXTENSIONS: a key (mode 0600) and a certificate from the root.
issue() {
  openssl req -new -newkey rsa:2048 -nodes -keyout "$dir/$1.key" -out "$dir/$1.csr" -subj "/CN=$2"
  openssl ca -config "$dir/openssl.cnf" -batch -notext -keyfile "$dir/root.key" -cert "$dir/root.pem" \
    -in "$dir/$1.csr" -out "$dir/$1.pem" -extensions "$3"
  chmod 0600 "$dir/$1.key"
}

init() {
  install -d -m 0700 -o root -g root "$dir"
  install -d -m 0700 -o root -g root "$ca"
  : > "$ca/index.txt"
  echo 01 > "$ca/serial"
  echo 1000 > "$ca/crlnumber"
  write_config
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$dir/root.key" -out "$dir/root.pem" -days 365 \
    -subj "/CN=Test PKINIT Root" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
  chmod 0600 "$dir/root.key"
  issue kdc dc1.ad.example.com kdc_ext
  issue testuser testuser client_testuser
  issue revokeduser revokeduser client_revokeduser
  # A second certificate for testuser's UPN. The reconciler maps only testuser.pem, so the KDC
  # must refuse this one ("No matching certificate mappings").
  issue second testuser-second client_testuser
  # A user outside the staff group, for the tests of who may sign in (client-ssh, server-authentik).
  issue outsider outsider client_outsider
  openssl ca -config "$dir/openssl.cnf" -keyfile "$dir/root.key" -cert "$dir/root.pem" \
    -gencrl -out "$dir/crl.pem"
}

revoke() {
  openssl ca -config "$dir/openssl.cnf" -keyfile "$dir/root.key" -cert "$dir/root.pem" \
    -revoke "$dir/revokeduser.pem"
  openssl ca -config "$dir/openssl.cnf" -keyfile "$dir/root.key" -cert "$dir/root.pem" \
    -gencrl -out "$dir/crl.pem"
}

case "$mode" in
  init) init ;;
  revoke) revoke ;;
  *)
    echo "usage: samba-test-pki init|revoke" >&2
    exit 2
    ;;
esac
