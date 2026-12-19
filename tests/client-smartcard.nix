# The client module (services.samba-dc.client) against a PKINIT DC: `kinit testuser` with a
# PKCS#11 token and its PIN, and nothing else. SoftHSM stands in for the card: it is a PKCS#11
# module as OpenSC is for a YubiKey's PIV application, so the path from krb5.conf through PKCS#11
# to PKINIT is the one a card takes. pcscd and the card reader are not exercised.
#
# What the test checks, in order:
#   - /etc/krb5.conf names the realm, the KDC, the PKINIT anchor, the token as the identity, and
#     maps auth.example.com to the realm; Chromium's policy allows Negotiate to it;
#   - testuser's key and certificate, loaded into the token, give a ticket with the PIN alone;
#   - a wrong PIN gives no ticket.
# checks.nixosTest "client-smartcard" gives the check vm-test-run-samba-nix-client-smartcard.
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

  softhsm = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
in
checks.nixosTest "client-smartcard" {
  nodes = {
    client = {
      environment = {
        etc."softhsm2.conf".text = ''
          directories.tokendir = /var/lib/softhsm/tokens/
          objectstore.backend = file
        '';
        # SoftHSM reads its configuration from here, in kinit as in the tools.
        sessionVariables.SOFTHSM2_CONF = "/etc/softhsm2.conf";
        systemPackages = [
          pkgs.openssl
          pkgs.softhsm
        ];
      };
      imports = [
        ../modules/client.nix
        pair.client
      ];
      programs.chromium.enable = true;
      services.samba-dc.client = {
        browser.negotiateHosts = [ "auth.example.com" ];
        enable = true;
        kdcs = [ pair.dcAddress ];
        realm = "AD.EXAMPLE.COM";
        smartCard = {
          caFile = "/run/samba-test-client/root.pem";
          enable = true;
          pkcs11Module = softhsm;
        };
      };
    };
    dc =
      { lib, ... }:
      {
        environment.systemPackages = [ pki ];
        imports = [ pair.dc ];
        networking.firewall.enable = false;
        services.samba-dc.server = {
          pkinit = {
            caFile = "/run/samba-test-pkinit/root.pem";
            enable = true;
            kdcCertificate = "/run/samba-test-pkinit/kdc.pem";
            kdcKey = "/run/samba-test-pkinit/kdc.key";
          };
          reconcile.enable = lib.mkForce true;
          users.testuser = {
            certificateFile = "/run/samba-test-pkinit/testuser.pem";
            gidNumber = 10001;
            mail = "testuser@example.com";
            uidNumber = 10001;
          };
        };
        systemd.services.samba-test-pki = {
          before = [ "samba-dc.service" ];
          description = "Test-only PKI: a root CA, the KDC and user certificates";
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
    PKI = "/run/samba-test-pkinit"
    CLIENT = "/run/samba-test-client"
    ENV = "SOFTHSM2_CONF=/etc/softhsm2.conf"
    MODULE = "${softhsm}"
    PIN = "246810"

    start_all()
    dc.wait_for_unit("samba-dc.service")
    dc.wait_for_open_port(88, "${pair.dcAddress}")
    dc.wait_until_succeeds('test "$(systemctl show -p ExecMainExitTimestampMonotonic --value samba-dc-reconcile.service)" -gt 0')
    result = dc.succeed("systemctl show -p Result --value samba-dc-reconcile.service").strip()
    assert result == "success", f"the reconciler did not succeed: {result}"

    with subtest("krb5.conf and the browser policy"):
        conf = client.succeed("cat /etc/krb5.conf")
        for text in [
            "default_realm = AD.EXAMPLE.COM",
            "kdc = ${pair.dcAddress}",
            f"pkinit_anchors = FILE:{CLIENT}/root.pem",
            f"pkinit_identities = PKCS11:module_name={MODULE}",
            "auth.example.com = AD.EXAMPLE.COM",
        ]:
            assert text in conf, f"krb5.conf lacks {text!r}:\n{conf}"
        client.succeed("grep -F '\"AuthServerAllowlist\":\"auth.example.com\"' /etc/chromium/policies/managed/extra.json")

    # The root CA, and testuser's key and certificate, through the test driver.
    def copy_to_client(name, mode="0600"):
        client.succeed(f"mkdir -p {CLIENT}")
        client.succeed(f"cat > {CLIENT}/{name} <<'PEM'\n" + dc.succeed(f"cat {PKI}/{name}") + "PEM\n")
        client.succeed(f"chmod {mode} {CLIENT}/{name}")

    copy_to_client("root.pem", "0644")
    copy_to_client("testuser.pem")
    copy_to_client("testuser.key")

    with subtest("the key and certificate go into the token"):
        client.succeed("mkdir -p /var/lib/softhsm/tokens")
        client.succeed(f"{ENV} softhsm2-util --init-token --free --label piv --pin {PIN} --so-pin 13579135")
        client.succeed(f"openssl pkey -in {CLIENT}/testuser.key -outform DER -out {CLIENT}/testuser.key.der")
        client.succeed(f"openssl x509 -in {CLIENT}/testuser.pem -outform DER -out {CLIENT}/testuser.der")
        tool = f"{ENV} ${pkgs.opensc}/bin/pkcs11-tool --module {MODULE} --login --pin {PIN}"
        client.succeed(f"{tool} --write-object {CLIENT}/testuser.key.der --type privkey --id 01 --label testuser")
        client.succeed(f"{tool} --write-object {CLIENT}/testuser.der --type cert --id 01 --label testuser")
        # Only the token holds the key from here on.
        client.succeed(f"rm {CLIENT}/testuser.key {CLIENT}/testuser.key.der")

    with subtest("kinit with the token's PIN gives a ticket"):
        client.succeed(f"printf '%s\\n' {PIN} | {ENV} KRB5CCNAME=/tmp/krb5cc-card kinit testuser")
        client.succeed("KRB5CCNAME=/tmp/krb5cc-card klist | grep -F 'krbtgt/AD.EXAMPLE.COM@AD.EXAMPLE.COM'")

    with subtest("a wrong PIN gives no ticket"):
        client.fail(f"printf '%s\\n' 000000 | {ENV} KRB5CCNAME=/tmp/krb5cc-wrong kinit testuser")
        client.fail("KRB5CCNAME=/tmp/krb5cc-wrong klist")
  '';
}
