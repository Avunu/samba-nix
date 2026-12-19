# PKINIT on the DC, with services.samba-dc.server.pkinit.enable and two smart-card users. The DC
# makes its own test PKI at boot (fixtures/server-pkinit/pki.sh), in /run, so no key is in the
# store. The client gets the root CA and the client certificates and keys through the test driver.
#
# What the test checks, in order:
#   - the Administrator's password sign-in still works (a positive control for the KDC);
#   - testuser signs in with its certificate, and its account has UF_SMARTCARD_REQUIRED and an
#     altSecurityIdentities mapping for that certificate;
#   - after an explicit password is set, testuser's password sign-in is refused (KDC_ERR_POLICY);
#   - a second certificate with the same UPN, which no mapping names, is refused;
#   - revokeduser signs in while the revocation list is empty, then after the list revokes its
#     certificate and the DC restarts, the KDC refuses it, while testuser still signs in;
#   - the KDC log has no "PKINIT: failed to load ID", which Heimdal logs when the KDC's identity
#     does not load (PKINIT then stays off);
#   - last, a revocation list truncated to nothing stops the DC before it starts.
# checks.nixosTest "server-pkinit" gives the check vm-test-run-samba-nix-server-pkinit.
{ pkgs, checks }:
let
  pair = import ./server-pair.nix { inherit pkgs; };

  pki = pkgs.writeShellApplication {
    name = "samba-test-pki";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.openssl
    ];
    text = builtins.readFile ./fixtures/server-pkinit/pki.sh;
  };
in
checks.nixosTest "server-pkinit" {
  nodes = {
    client = {
      # The PKINIT client's krb5.conf, with the test root as the anchor for the KDC's certificate.
      # Certificate sign-ins use Heimdal's kinit (testScript): MIT's kinit prompts for a password
      # before it tries PKINIT, and fails when stdin is empty. Password sign-ins stay with MIT's
      # kinit, which reads the password from stdin; Heimdal's reads it from the terminal.
      environment.etc."samba-test/krb5-pkinit.conf".text = ''
        [libdefaults]
          default_realm = AD.EXAMPLE.COM
          dns_lookup_kdc = false
          dns_lookup_realm = false
        [realms]
          AD.EXAMPLE.COM = {
            kdc = ${pair.dcAddress}
            pkinit_anchors = FILE:/run/samba-test-client/root.pem
          }
      '';
      imports = [ pair.client ];
    };
    dc =
      { lib, ... }:
      {
        # The client reaches the KDC directly. The firewall has its own check.
        environment.systemPackages = [ pki ];
        imports = [ pair.dc ];
        networking.firewall.enable = false;
        services.samba-dc.server = {
          logLevel = "0 auth_audit:2 kerberos:3";
          pkinit = {
            caFile = "/run/samba-test-pkinit/root.pem";
            enable = true;
            kdcCertificate = "/run/samba-test-pkinit/kdc.pem";
            kdcKey = "/run/samba-test-pkinit/kdc.key";
            revocationList = "/run/samba-test-pkinit/crl.pem";
          };
          # server-pair turns the reconciler off. This test needs it: it writes the mappings.
          reconcile.enable = lib.mkForce true;
          users = {
            revokeduser = {
              certificateFile = "/run/samba-test-pkinit/revokeduser.pem";
              gidNumber = 10002;
              mail = "revokeduser@example.com";
              uidNumber = 10002;
            };
            testuser = {
              certificateFile = "/run/samba-test-pkinit/testuser.pem";
              gidNumber = 10001;
              mail = "testuser@example.com";
              uidNumber = 10001;
            };
          };
        };
        # The test PKI, made at boot before the DC reads it. Oneshot, and the DC requires it.
        systemd.services.samba-test-pki = {
          before = [ "samba-dc.service" ];
          description = "Test-only PKI for the PKINIT checks: a root CA, the KDC and user certificates";
          requiredBy = [ "samba-dc.service" ];
          serviceConfig = {
            ExecStart = "${pki}/bin/samba-test-pki init";
            RemainAfterExit = true;
            Type = "oneshot";
          };
          wantedBy = [ "multi-user.target" ];
        };
      };
  };
  testScript = ''
    import shlex

    PKI = "/run/samba-test-pkinit"
    CLIENT = "/run/samba-test-client"
    REALM = "AD.EXAMPLE.COM"
    KRB5 = "KRB5_CONFIG=/etc/samba-test/krb5-pkinit.conf"
    KINIT = "${pkgs.heimdal}/bin/kinit"
    KLIST = "${pkgs.heimdal}/bin/klist"

    start_all()
    dc.wait_for_unit("samba-test-pki.service")
    dc.wait_for_unit("samba-dc.service")
    dc.wait_for_open_port(88, "${pair.dcAddress}")
    dc.wait_for_open_port(636, "${pair.dcAddress}")
    # The reconciler is a oneshot, so it is inactive once it has run: wait for its exit, then check it.
    dc.wait_until_succeeds('test "$(systemctl show -p ExecMainExitTimestampMonotonic --value samba-dc-reconcile.service)" -gt 0')
    result = dc.succeed("systemctl show -p Result --value samba-dc-reconcile.service").strip()
    assert result == "success", f"the reconciler did not succeed: {result}"

    # The client's copies of the root CA and the certificates. The keys go from the DC's /run to
    # the client's /run through the test driver, not through the Nix store.
    def copy_to_client(name, mode="0600"):
        client.succeed(f"mkdir -p {CLIENT}")
        client.succeed(f"cat > {CLIENT}/{name} <<'PEM'\n" + dc.succeed(f"cat {PKI}/{name}") + "PEM\n")
        client.succeed(f"chmod {mode} {CLIENT}/{name}")

    copy_to_client("root.pem", "0644")
    for name in ["testuser.pem", "testuser.key", "revokeduser.pem", "revokeduser.key", "second.pem", "second.key"]:
        copy_to_client(name)

    def kinit_cert(login, cert):
        # The certificate and key are given as a FILE identity (--pk-user), so kinit does not prompt.
        return client.execute(
            f"{KRB5} KRB5CCNAME=/tmp/krb5cc-{login}-{cert} "
            f"{KINIT} --pk-user=FILE:{CLIENT}/{cert}.pem,{CLIENT}/{cert}.key "
            f"{login}@{REALM} < /dev/null 2>&1"
        )

    def kinit_password(login, password):
        return client.execute(
            f"printf '%s\\n' {shlex.quote(password)} | {KRB5} KRB5CCNAME=/tmp/krb5cc-{login}-pw "
            f"kinit {login}@{REALM} 2>&1"
        )

    def kdc_log():
        return dc.succeed("journalctl --no-pager -b")

    # Positive control: the KDC and the client work for a password sign-in.
    admin_password = dc.succeed("cat /var/lib/samba-test/admin-password").strip()
    status, output = kinit_password("administrator", admin_password)
    assert status == 0, f"the Administrator's password sign-in failed: {output}"

    # testuser's account: UF_SMARTCARD_REQUIRED (0x40000), and a mapping for its certificate.
    uac = int(dc.succeed("samba-tool user show testuser | sed -n 's/^userAccountControl: //p'").strip())
    assert uac & 0x40000, f"testuser's userAccountControl {uac} lacks UF_SMARTCARD_REQUIRED"
    dc.succeed("samba-tool user show testuser | grep -F 'altSecurityIdentities: X509:<I>'")

    # testuser signs in with its certificate.
    status, output = kinit_cert("testuser", "testuser")
    assert status == 0, f"testuser's certificate sign-in failed: {output}"
    client.succeed(f"KRB5CCNAME=/tmp/krb5cc-testuser-testuser {KLIST} | grep -F 'krbtgt/{REALM}'")

    # An explicit password does not reopen Kerberos password sign-in: the KDC refuses it by policy.
    # LDAP simple bind and NTLM are not checked here.
    dc.succeed("samba-tool user setpassword testuser --newpassword='Testuser-Passphrase-2026!'")
    status, output = kinit_password("testuser", "Testuser-Passphrase-2026!")
    assert status != 0, "testuser's password sign-in was accepted"
    assert "KDC policy rejects request" in output, f"unexpected password refusal: {output}"

    # A certificate with the same UPN that no mapping names: refused, with the reason in the log.
    status, output = kinit_cert("testuser", "second")
    assert status != 0, "a certificate with no mapping was accepted"
    dc.wait_until_succeeds("journalctl --no-pager -b | grep -F 'PKINIT: No matching certificate mappings'")

    # revokeduser signs in while the revocation list is empty.
    status, output = kinit_cert("revokeduser", "revokeduser")
    assert status == 0, f"revokeduser's certificate sign-in failed before revocation: {output}"

    # Revoke it, restart the DC so the KDC reads the new list, and refuse it. testuser still works.
    dc.succeed("samba-test-pki revoke")
    dc.succeed("systemctl restart samba-dc.service")
    dc.wait_for_unit("samba-dc.service")
    dc.wait_for_open_port(88, "${pair.dcAddress}")
    status, output = kinit_cert("revokeduser", "revokeduser")
    assert status != 0, "a revoked certificate was accepted"
    dc.wait_until_succeeds("journalctl --no-pager -b | grep -F 'Certificate revoked by issuer in CRL'")
    status, output = kinit_cert("testuser", "testuser")
    assert status == 0, f"testuser's certificate sign-in failed after the revocation: {output}"

    # Heimdal logs this line when it cannot load the KDC's identity; PKINIT then stays off.
    assert "PKINIT: failed to load ID" not in kdc_log(), "the KDC failed to load its PKINIT identity"

    # Last: a revocation list truncated to nothing stops the DC before it starts.
    dc.succeed(f"truncate -s 0 {PKI}/crl.pem")
    dc.fail("systemctl restart samba-dc.service")
    dc.wait_until_succeeds(
        f"journalctl --no-pager -b | grep -F 'samba-nix: pkinit: revocationList {PKI}/crl.pem: is missing or empty'"
    )
  '';
}
