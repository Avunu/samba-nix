"""samba-nix server VM checks. Runs in the NixOS test VM as real root.

These checks run against the module: the configure step, provisioning, the stand-ins and
the systemd units. Each check prints one RESULT line, and a failed check does not stop the
run. The exit status is 1 when any check fails.
"""

import base64
import os
import re
import subprocess
import sys
import time
import traceback
import urllib.parse

import ldb
from samba.auth import system_session
from samba.credentials import DONT_USE_KERBEROS, Credentials
from samba.dcerpc import security
from samba.ndr import ndr_unpack
from samba.param import LoadParm
from samba.samdb import SamDB

CONF = "/etc/samba/smb.conf"
PRIV = "/var/lib/samba/private"
TLS = f"{PRIV}/tls"
TEST = "/var/lib/samba-test"
TEST_TLS = f"{TEST}/tls"
WRITER = "/etc/samba-test/writer.py"
LDAPMODIFY = "/etc/samba-test/ldapmodify"
DC = "198.51.100.10"
APP_ADDRESS = "203.0.113.10"
BASE = "DC=ad,DC=example,DC=com"
OU = f"OU=Staff,{BASE}"
BIND_ACCOUNT = "svc-authelia"


def read_secret(name):
    with open(f"{TEST}/{name}", encoding="utf-8") as handle:
        return handle.read().rstrip("\r\n")


ADMIN_PW = read_secret("admin-password")
BIND_PW = read_secret("bind-password")
PASS_A = "correct horse battery staple 2026"
PASS_B = "another long passphrase 2026"
PASS_C = "a third passphrase for the change test"
SHORT = "Short1!x"

RESET_RIGHT = "00299570-246d-11d0-a768-00aa006e0529"  # User-Force-Change-Password
RIGHT_CHANGE = "ab721a53-1e2f-11d0-9819-00aa0040529b"  # User-Change-Password
CLASS_USER = "bf967aba-0de6-11d0-a285-00aa003049e2"  # the user class, for ACE scope

RESULTS = []


def sh(cmd):
    proc = subprocess.run(cmd, check=False, shell=True, capture_output=True, text=True)
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def record(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    text = " | ".join(str(detail).splitlines())[:600]
    print(f"RESULT {'PASS' if ok else 'FAIL'} {name} :: {text}", flush=True)


def note(text):
    print(f"NOTE {text}", flush=True)


def guarded(name, fn):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - a crash is a finding, not a reason to stop
        traceback.print_exc()
        record(name, False, f"exception {type(exc).__name__}: {exc}")


# ---- connections and attribute helpers --------------------------------------


def ldapi_url():
    # Two ldapi sockets exist. private/ldapi is the non-privileged one and gives root an
    # unauthenticated session (ldap_server.c:1493). The privileged one is ldap_priv/ldapi.
    path = f"{PRIV}/ldap_priv/ldapi"
    if sh(f"test -S {path}")[0] != 0:
        raise RuntimeError(f"privileged ldapi socket missing: {path}")
    return "ldapi://" + urllib.parse.quote(path, safe="")


def load_lp():
    lp = LoadParm()
    lp.load(CONF)
    # The test root has no CRL, so the strict default fails before any check runs.
    lp.set("tls verify peer", "ca_only")
    return lp


def db_system():
    lp = load_lp()
    creds = Credentials()
    creds.guess(lp)
    return SamDB(
        url=ldapi_url(), session_info=system_session(), credentials=creds, lp=lp
    )


def db_as(user, password, url=None):
    lp = load_lp()
    creds = Credentials()
    creds.guess(lp)
    creds.set_domain("EXAMPLE")
    creds.set_username(user)
    creds.set_password(password)
    creds.set_kerberos_state(DONT_USE_KERBEROS)
    return SamDB(url=url or ldapi_url(), credentials=creds, lp=lp)


def lookup(db, sam):
    """The DN and SID of a sAMAccountName, or (None, None) when there is none."""
    res = db.search(
        base=BASE,
        scope=ldb.SCOPE_SUBTREE,
        expression=f"(sAMAccountName={sam})",
        attrs=["objectSid"],
    )
    if len(res) == 0:
        return None, None
    return str(res[0].dn), str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0]))


def get(db, dn, attr):
    res = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=[attr])
    return str(res[0][attr][0]) if attr in res[0] else None


def utf16_quoted(pw):
    return base64.b64encode(f'"{pw}"'.encode("utf-16-le")).decode()


def ldif_replace(dn, pw):
    return f"dn: {dn}\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: {utf16_quoted(pw)}\n-\n"


def ldif_change(dn, old, new):
    return (
        f"dn: {dn}\nchangetype: modify\n"
        f"delete: unicodePwd\nunicodePwd:: {utf16_quoted(old)}\n-\n"
        f"add: unicodePwd\nunicodePwd:: {utf16_quoted(new)}\n-\n"
    )


def try_ldif(db, ldif):
    try:
        db.modify_ldif(ldif)
        return True, "accepted"
    except ldb.LdbError as exc:
        return False, str(exc).splitlines()[0][:220]


# ---- DC process, TLS and listener helpers ------------------------------------


def main_pid():
    return sh("systemctl show -p MainPID --value samba-dc")[1]


def dc_state():
    return sh("systemctl is-active samba-dc")[1]


def privileged_ready():
    # The checks read the directory over the privileged ldapi socket, which can answer a little
    # after the TCP listener does. Ready means its root DSE names the domain: until then
    # SamDB.domain_dn() returns 'None' and every write that needs the base DN fails.
    try:
        return db_system().domain_dn() not in ("", "None")
    except Exception:  # noqa: BLE001 -- not ready yet; the caller retries
        return False


def wait_ready(seconds=120):
    for _ in range(seconds):
        if sh(f"samba-tool domain info {DC}")[0] == 0 and privileged_ready():
            return True
        time.sleep(1)
    return False


def wait_until(predicate, seconds=20):
    # reload-certs is asynchronous: the prefork workers pick the new certificate up later.
    for _ in range(seconds):
        if predicate():
            return True
        time.sleep(1)
    return predicate()


def served_serial():
    return sh(
        f"echo | openssl s_client -connect {DC}:636 2>/dev/null "
        "| openssl x509 -noout -serial 2>/dev/null"
    )[1]


def served_chain_len():
    return sh(
        f"echo | openssl s_client -connect {DC}:636 -showcerts 2>/dev/null "
        "| grep -c 'BEGIN CERTIFICATE'"
    )[1]


def served_verify():
    return sh(
        f"echo | openssl s_client -connect {DC}:636 -CAfile {TEST_TLS}/root.pem 2>&1 "
        "| grep -m1 'Verify return code'"
    )[1]


def served_leaf_curve():
    return sh(
        f"echo | openssl s_client -connect {DC}:636 2>/dev/null "
        "| openssl x509 -noout -text 2>/dev/null | grep -m1 'ASN1 OID'"
    )[1]


def listeners():
    _, out = sh("ss -H -tuln")
    rows = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5:
            rows.append(parts[4])
    return rows


def policy_text():
    return sh("samba-tool domain passwordsettings show")[1]


def reset_aces(sid):
    """The reset ACEs for the bind account on the scope, as dsacl get shows them."""
    listing = sh(f"samba-tool dsacl get --objectdn='{OU}'")[1]
    pattern = rf"\(OA;[^;)]*;CR;{RESET_RIGHT};[^;)]*;{re.escape(sid)}\)"
    return re.findall(pattern, listing, re.IGNORECASE)


# ---- checks ------------------------------------------------------------------


def t_module_state():
    # The private directory is 0700, the key is 0600 root,
    # Samba binds to the DC address only, and the smb.conf carries no rfc2307 setting.
    mode = os.stat(PRIV).st_mode & 0o777
    record("/var/lib/samba/private is mode 0700", mode == 0o700, oct(mode))
    key = os.stat(f"{TLS}/key.pem")
    record(
        "the TLS key is mode 0600, owned by root",
        (key.st_mode & 0o777) == 0o600 and key.st_uid == 0,
        f"mode={oct(key.st_mode & 0o777)} uid={key.st_uid}",
    )
    with open(CONF, encoding="utf-8") as handle:
        conf = handle.read()
    record(
        "smb.conf binds the DC address only, with bind interfaces only",
        f"interfaces = {DC}/32" in conf and "bind interfaces only = yes" in conf,
        DC,
    )
    record(
        "smb.conf has no rfc2307 setting (provisioned without --use-rfc2307)",
        "rfc2307" not in conf.lower(),
        "",
    )


def t_provision_idempotent():
    # Provisioning runs once. A second start keeps the same database (samba-dc-admin.py).
    before = os.stat(f"{PRIV}/sam.ldb").st_ino
    rc, out = sh("systemctl restart samba-dc-provision.service")
    # The DC requires the provisioning unit, so a restart of one restarts the other.
    ready = wait_ready()
    after = os.stat(f"{PRIV}/sam.ldb").st_ino
    record(
        "provisioning runs once: a second start keeps the database",
        rc == 0 and ready and before == after,
        f"rc={rc} ready={ready} inode {before}->{after} {out[:200]}",
    )


def t_journal():
    # Neither password is printed by provisioning, configure or the DC.
    _, journal = sh(
        "journalctl --no-pager -b -u samba-dc-provision.service "
        "-u samba-dc-configure.service -u samba-dc.service"
    )
    leaked = [
        label
        for label, value in (("admin", ADMIN_PW), ("bind", BIND_PW))
        if value in journal
    ]
    record(
        "no password in the journal",
        not leaked and len(journal) > 0,
        f"leaked={leaked} journal bytes={len(journal)}",
    )


def t_directory_state():
    # The reconciler's create path, and the state Authelia relies on.
    db = db_system()
    generated = "Generated-" + os.urandom(16).hex() + "-Aa1!"
    db.newuser(
        "alice",
        generated,
        userou="OU=Staff",
        mailaddress="alice@example.com",
        setpassword=True,
    )
    dn, _ = lookup(db, "alice")
    uac = int(get(db, dn, "userAccountControl"))
    pls = get(db, dn, "pwdLastSet")
    mail = get(db, dn, "mail")
    record(
        "newuser with generated password: enabled, pwdLastSet set, mail kept",
        (uac & 0x2) == 0 and pls not in (None, "0") and mail == "alice@example.com",
        f"UAC={uac} pwdLastSet={pls} mail={mail} dn={dn}",
    )

    db.newuser("nopw", "", userou="OU=Staff", setpassword=False)
    dn2, _ = lookup(db, "nopw")
    uac2 = int(get(db, dn2, "userAccountControl"))
    pls2 = get(db, dn2, "pwdLastSet")
    record(
        "newuser without a password: disabled, pwdLastSet 0 (Authelia excludes it)",
        (uac2 & 0x2) != 0 and pls2 == "0",
        f"UAC={uac2} pwdLastSet={pls2}",
    )

    # The POSIX attributes are writable with no --use-rfc2307 at provision.
    ldif = (
        f"dn: {dn}\nchangetype: modify\n"
        "replace: uidNumber\nuidNumber: 10001\n-\n"
        "replace: gidNumber\ngidNumber: 10001\n-\n"
        "replace: loginShell\nloginShell: /bin/bash\n-\n"
        "replace: unixHomeDirectory\nunixHomeDirectory: /home/alice\n-\n"
        "replace: gecos\ngecos: Alice Example\n-\n"
    )
    ok, msg = try_ldif(db, ldif)
    back = [
        get(db, dn, attr)
        for attr in (
            "uidNumber",
            "gidNumber",
            "loginShell",
            "unixHomeDirectory",
            "gecos",
        )
    ]
    record(
        "uidNumber, gidNumber, loginShell, unixHomeDirectory and gecos are writable",
        ok and back == ["10001", "10001", "/bin/bash", "/home/alice", "Alice Example"],
        f"{msg} back={back}",
    )


def t_policy():
    # The policy is applied on every start by samba-dc-configure, with minimum age 0. Each
    # value is checked exactly; a substring match would pass "10" for "110".
    shown = [line.strip() for line in policy_text().splitlines()]
    wanted = [
        "Password complexity: off",
        "Password history length: 24",
        "Minimum password length: 12",
        "Minimum password age (days): 0",
        "Maximum password age (days): 0",
        "Account lockout duration (mins): 15",
        "Account lockout threshold (attempts): 10",
        "Reset account lockout after (mins): 30",
    ]
    missing = [line for line in wanted if line not in shown]
    record(
        "passphrase policy applied on start: every value of the policy",
        not missing,
        f"missing={missing}",
    )


def t_reset_right():
    # The bind account holds the reset right on OU=Staff only. The module grants it.
    db = db_system()
    svc_dn, sid_svc = lookup(db, BIND_ACCOUNT)
    record("configure created the bind account", svc_dn is not None, str(svc_dn))
    aces = reset_aces(sid_svc)
    record(
        "grant from configure: reset right on OU=Staff for the bind account",
        len(aces) == 1,
        f"aces={aces}",
    )

    # Idempotent: a second configure writes no second ACE and leaves the policy as it was.
    policy_before = policy_text()
    rc, out = sh("systemctl restart samba-dc-configure.service")
    record(
        "configure is idempotent: a restart keeps one reset ACE and the same policy",
        rc == 0 and len(reset_aces(sid_svc)) == 1 and policy_text() == policy_before,
        f"rc={rc} aces={len(reset_aces(sid_svc))} {out[:200]}",
    )

    db.newuser("admin1", ADMIN_PW)  # admin, outside the OU
    db.newuser("adminInOU", ADMIN_PW, userou="OU=Staff")  # admin, inside the OU
    sh("samba-tool group addmembers 'Domain Admins' admin1,adminInOU")

    alice_dn, _ = lookup(db, "alice")
    admin1_dn, _ = lookup(db, "admin1")
    inou_dn, _ = lookup(db, "adminInOU")
    svc = db_as(BIND_ACCOUNT, BIND_PW)

    ok, msg = try_ldif(svc, ldif_replace(alice_dn, SHORT))
    record(
        "policy enforced on a reset (8 characters under the 12 minimum)",
        not ok,
        msg,
    )

    before = get(db, alice_dn, "pwdLastSet")
    ok, msg = try_ldif(svc, ldif_replace(alice_dn, PASS_A))
    after = get(db, alice_dn, "pwdLastSet")
    record("bind account resets a user inside the OU (ldapi)", ok, msg)
    record(
        "reset sets pwdLastSet to now",
        ok and after != before,
        f"before={before} after={after}",
    )

    ok, msg = try_ldif(svc, ldif_replace(admin1_dn, PASS_B))
    record("bind account cannot reset an admin outside the OU", not ok, msg)

    ok, msg = try_ldif(svc, ldif_replace(inou_dn, PASS_B))
    record("admin inside the OU is in scope (no AdminSDHolder in Samba)", ok, msg)

    # Positive control: SASL sealed over plain 389 counts as encrypted.
    try:
        sealed = db_as(BIND_ACCOUNT, BIND_PW, url=f"ldap://{DC}")
        ok, msg = try_ldif(sealed, ldif_replace(alice_dn, PASS_B))
    except ldb.LdbError as exc:
        ok, msg = False, str(exc).splitlines()[0][:220]
    record("sealed SASL over plain 389 accepts a reset (sealed counts)", ok, msg)

    # Plain simple bind over 389, unsealed: this case is refused.
    path = "/var/lib/samba-test/plain-reset.ldif"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(ldif_replace(alice_dn, PASS_B))
    with open(LDAPMODIFY, encoding="utf-8") as handle:
        ldapmodify = handle.read().strip()
    rc, out = sh(
        f"{ldapmodify} -x -H ldap://{DC} -D 'CN={BIND_ACCOUNT},CN=Users,{BASE}' "
        f"-w '{BIND_PW}' -f {path}"
    )
    record(
        "unsealed simple bind over plain 389 is refused for a password write",
        rc != 0,
        f"rc={rc} {out[:300]}",
    )

    # LDAPS: the transport Authelia uses. Trust the test root.
    os.environ["LDAPTLS_CACERT"] = f"{TEST_TLS}/root.pem"
    try:
        tls_db = db_as(BIND_ACCOUNT, BIND_PW, url=f"ldaps://{DC}")
        ok, msg = try_ldif(tls_db, ldif_replace(alice_dn, PASS_B))
    except ldb.LdbError as exc:
        ok, msg = False, str(exc).splitlines()[0][:220]
    record("reset over LDAPS is accepted (the transport Authelia uses)", ok, msg)

    # Delete plus add is a change. AD's default user SD grants Everyone User-Change-Password
    # (ab721a53, WD), so the bind account holds the change right with no grant of ours. The
    # old password is then the control. PASS_C is new: history 24 refuses reuse.
    ok, msg = try_ldif(svc, ldif_change(alice_dn, "not the current password", PASS_C))
    record(
        "delete+add with a wrong old password is refused (the old password is the control)",
        not ok and "old password" in msg.lower(),
        msg,
    )
    ok, msg = try_ldif(svc, ldif_change(alice_dn, PASS_B, PASS_C))
    record(
        "delete+add with the right old password is accepted (change right via Everyone)",
        ok,
        msg,
    )
    _, sd = sh(f"samba-tool dsacl get --objectdn='{alice_dn}'")
    aces = re.findall(rf"\(OA;;CR;{RIGHT_CHANGE};;[A-Z0-9-]+\)", sd)
    record(
        "alice's SD carries User-Change-Password ACEs (default user class)",
        len(aces) > 0,
        f"ACEs={aces}",
    )

    # Control: an account with no grants on the OU, changing with the right old password.
    none_password = "Svc-None-Test-Passphrase-2026"
    db = db_system()
    db.newuser("svc-none", none_password)
    none_db = db_as("svc-none", none_password)
    ok, msg = try_ldif(
        none_db, ldif_change(alice_dn, PASS_C, "a fourth passphrase, new to history")
    )
    record(
        "control: no-grant account changes with the old password (default ACE)", ok, msg
    )


def t_address_binding():
    # The DC listens on its own address only, and registers that address in DNS.
    addrs = sorted(
        {
            a.rsplit(":", 1)[0]
            for a in listeners()
            if a.rsplit(":", 1)[-1] in ("53", "88", "389")
        }
    )
    record(
        "DNS, Kerberos and LDAP listen on the DC address and not on the app address",
        DC in addrs and APP_ADDRESS not in addrs,
        f"listen addresses={addrs}",
    )
    _, dns = sh(
        f"samba-tool dns query {DC} ad.example.com dc1 A -U 'administrator%{ADMIN_PW}'"
    )
    sh("samba_dnsupdate --all-names --verbose")
    _, dns2 = sh(
        f"samba-tool dns query {DC} ad.example.com dc1 A -U 'administrator%{ADMIN_PW}'"
    )
    record(
        "dc1 A records after dnsupdate carry only the stable address",
        APP_ADDRESS not in dns2 and DC in dns2,
        f"before={dns!r} after={dns2!r}",
    )


def t_tls_reload():
    # Renewal swaps the leaf with reload-certs, with no restart.
    base = served_serial()
    record(
        "TLS baseline: leaf v1 served with the intermediate",
        base.startswith("serial=")
        and served_chain_len() == "2"
        and "0 (ok)" in served_verify(),
        f"{base} chain={served_chain_len()} verify={served_verify()}",
    )
    record(
        "served leaf is an ECDSA P-384 key (the module's acme keyType)",
        "secp384r1" in served_leaf_curve(),
        served_leaf_curve(),
    )

    pid = main_pid()
    sh(
        f"cp {TEST_TLS}/v2.key {TLS}/key.pem && chmod 0600 {TLS}/key.pem && "
        f"cp {TEST_TLS}/v2-chain.pem {TLS}/cert.pem"
    )
    t0 = time.time()
    rc, out = sh("smbcontrol ldap_server reload-certs")
    took = wait_until(lambda: served_serial() != base)
    new = served_serial()
    record(
        "renewal: reload-certs serves the new leaf with no restart",
        rc == 0
        and took
        and main_pid() == pid
        and served_chain_len() == "2"
        and "0 (ok)" in served_verify(),
        f"rc={rc} out={out!r} {base} -> {new} after {time.time() - t0:.1f}s "
        f"pid {pid}->{main_pid()} chain={served_chain_len()} verify={served_verify()}",
    )

    # cert.pem must carry the intermediate, or clients cannot verify.
    sh(f"cp {TEST_TLS}/v2.pem {TLS}/cert.pem")
    sh("smbcontrol ldap_server reload-certs")
    wait_until(lambda: served_chain_len() == "1")
    record(
        "leaf-only cert.pem fails to verify (the full chain is required)",
        served_chain_len() == "1" and "0 (ok)" not in served_verify(),
        f"chain={served_chain_len()} verify={served_verify()}",
    )
    sh(f"cp {TEST_TLS}/v2-chain.pem {TLS}/cert.pem")
    sh("smbcontrol ldap_server reload-certs")
    wait_until(lambda: served_chain_len() == "2")

    # A bad key on reload must leave the running DC and the old certificate alone.
    pid = main_pid()
    before = served_serial()
    sh(f"chmod 0644 {TLS}/key.pem")
    rc, out = sh("smbcontrol ldap_server reload-certs")
    time.sleep(8)
    after = served_serial()
    alive = dc_state() == "active" and main_pid() == pid
    record(
        "bad key (mode 0644) on reload: DC stays up, old cert kept",
        alive and after == before,
        f"rc={rc} out={out!r} active={dc_state()} serial {before} -> {after}",
    )
    sh(f"chmod 0600 {TLS}/key.pem")
    sh("smbcontrol ldap_server reload-certs")
    wait_until(lambda: served_serial() != before)


def t_bad_key_start():
    # A bad key at start takes the whole DC down, so the unit must refuse to start.
    sh("systemctl stop samba-dc")
    sh(f"chmod 0644 {TLS}/key.pem")
    sh("systemctl reset-failed samba-dc; systemctl start samba-dc")
    wait_until(lambda: dc_state() in ("inactive", "failed"), seconds=40)
    state = dc_state()
    down = [
        a for a in listeners() if a.rsplit(":", 1)[-1] in ("53", "88", "389", "636")
    ]
    record(
        "bad key at start: the whole DC refuses to start (DNS, Kerberos, LDAP)",
        state in ("inactive", "failed") and not down,
        f"state={state} listeners={down}",
    )
    sh(f"chmod 0600 {TLS}/key.pem")
    sh("systemctl reset-failed samba-dc; systemctl start samba-dc")
    record("DC restarted with the good key", wait_ready(), "")


def t_key_mismatch_at_start():
    # A key from another renewal passes the mode and owner checks, but it does not match
    # cert.pem, so the DC must still refuse to start. Restore the matching key afterwards.
    sh("systemctl stop samba-dc")
    sh(f"install -m 0600 -o root -g root {TLS}/key.pem {TEST}/key.good.pem")
    sh(
        f"openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out {TEST}/key.other.pem"
    )
    sh(f"install -m 0600 -o root -g root {TEST}/key.other.pem {TLS}/key.pem")
    sh("systemctl reset-failed samba-dc; systemctl start samba-dc")
    wait_until(lambda: dc_state() in ("inactive", "failed"), seconds=40)
    state = dc_state()
    down = [
        a for a in listeners() if a.rsplit(":", 1)[-1] in ("53", "88", "389", "636")
    ]
    record(
        "a key that does not match cert.pem: the DC refuses to start",
        state in ("inactive", "failed") and not down,
        f"state={state} listeners={down}",
    )
    sh(f"install -m 0600 -o root -g root {TEST}/key.good.pem {TLS}/key.pem")
    sh(f"rm -f {TEST}/key.good.pem {TEST}/key.other.pem")
    sh("systemctl reset-failed samba-dc; systemctl start samba-dc")
    record("DC restarted with the matching key", wait_ready(), "")


def t_kerberos_and_ldaps():
    # The domain answers, the administrator gets a Kerberos ticket, and an LDAPS search over
    # TLS returns a staff account. The KDC is named in a private
    # krb5.conf, so the check does not depend on DNS.
    realm = "AD.EXAMPLE.COM"
    krb5 = f"{TEST}/krb5.conf"
    with open(krb5, "w", encoding="utf-8") as handle:
        handle.write(
            f"[libdefaults]\n  default_realm = {realm}\n  dns_lookup_kdc = false\n"
            f"  dns_lookup_realm = false\n  ticket_lifetime = 1h\n"
            f"[realms]\n  {realm} = {{\n    kdc = {DC}\n  }}\n"
        )
    env = f"KRB5_CONFIG={krb5} KRB5CCNAME={TEST}/ccache"
    info_rc, info = sh(f"samba-tool domain info {DC}")
    record(
        "samba-tool domain info reports the realm",
        info_rc == 0 and "ad.example.com" in info.lower(),
        info.splitlines()[0] if info else "",
    )
    kinit_rc, kinit_out = sh(
        f"printf '%s\\n' '{ADMIN_PW}' | {env} kinit administrator@{realm} 2>&1"
    )
    _, tickets = sh(f"{env} klist")
    record(
        "the administrator gets a Kerberos ticket from the DC",
        kinit_rc == 0 and f"krbtgt/{realm}" in tickets,
        f"kinit rc={kinit_rc} {kinit_out!r} klist={tickets!r}",
    )
    ldap_rc, ldap = sh(
        f"LDAPTLS_CACERT={TLS}/ca.pem ldapsearch -LLL -x -H ldaps://{DC} "
        f"-D 'CN=administrator,CN=Users,{BASE}' -w '{ADMIN_PW}' -b '{BASE}' "
        "'(sAMAccountName=alice)' dn"
    )
    record(
        "an LDAPS search over TLS finds a staff account",
        ldap_rc == 0 and "CN=alice,OU=Staff," in ldap,
        f"rc={ldap_rc} {ldap!r}",
    )
    sh(f"rm -f {TEST}/ccache")


def t_crash_mid_write():
    # dbcheck after a kill mid-write.
    writer = subprocess.Popen(
        [sys.executable, WRITER],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(10)
    sh("systemctl kill -s SIGKILL samba-dc")
    try:
        writer.wait(timeout=60)
    except subprocess.TimeoutExpired:
        writer.kill()
    time.sleep(3)
    sh("systemctl reset-failed samba-dc; systemctl restart samba-dc")
    ready = wait_ready()
    _, count = sh("samba-tool user list | grep -c '^load'")
    _, check = sh("samba-tool dbcheck --cross-ncs")
    summary = check.splitlines()[-1] if check else ""
    record(
        "dbcheck clean after SIGKILL mid-write",
        ready and "(0 errors)" in check,
        f"ready={ready} load-users={count} dbcheck last line={summary!r}",
    )


def main():
    rc, out = sh("samba -V")
    record("Samba build reports 4.25.3", rc == 0 and "4.25.3" in out, out)
    guarded("module state: directory modes, TLS key, smb.conf", t_module_state)
    guarded("provisioning runs once", t_provision_idempotent)
    guarded("no password in the journal", t_journal)
    guarded("newuser state and POSIX attributes", t_directory_state)
    guarded("passphrase policy", t_policy)
    guarded("reset right, policy on reset, LDAPS, change right", t_reset_right)
    guarded("address binding and records", t_address_binding)
    guarded("domain info, Kerberos ticket and LDAPS search", t_kerberos_and_ldaps)
    guarded("TLS renewal and bad key on reload", t_tls_reload)
    guarded("bad key at start", t_bad_key_start)
    guarded("key that does not match cert.pem at start", t_key_mismatch_at_start)
    guarded("dbcheck after SIGKILL", t_crash_mid_write)

    passed = sum(1 for _, ok in RESULTS if ok)
    print(f"SUMMARY {passed}/{len(RESULTS)} checks passed", flush=True)
    note(
        "Not tested here: UDP over WARP with QUIC pinned needs a WARP client, "
        "the node clock needs the real node, and the ZFS xattr setting needs ZFS. "
        "The Let's Encrypt renewal through samba-dc-tls-sync has no test yet; "
        "the reconciler is off in this VM (tests/reconciler.nix covers it)."
    )
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
