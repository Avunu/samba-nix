# The client module's domain join (services.samba-dc.client.join) against a PKINIT DC, with a
# SoftHSM token standing in for the card, as in client-smartcard.
#
# What the test checks, in order:
#   - the DC grants the staff group, which the reconciler declares, the right to create computers;
#   - before the join there is no keytab, and SSSD does not start;
#   - `samba-dc-join testuser`, as root, with the token's PIN alone, creates the computer account
#     and /etc/krb5.keytab; adcli testjoin passes, and SSSD starts;
#   - SSSD resolves testuser with the DC's uidNumber, its home and bash, and the staff group;
#   - SSSD's certificate mapping rule gives the altSecurityIdentities value the DC holds;
#   - testuser signs in at the console with the card's PIN, gets a home directory and a ticket;
#   - through greetd, a greeter gets a secret PIN prompt, and the session it starts has a ticket;
#   - a wrong PIN at the console is refused.
# checks.nixosTest "client-join" gives the check vm-test-run-samba-nix-client-join.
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

  # SSSD runs its card helper, p11_child, with a clean environment, so SOFTHSM2_CONF does not
  # reach it. This SoftHSM carries its configuration where it looks by default. p11_child also
  # skips a slot that is not removable, as a card reader's is; slots.removable makes SoftHSM's so.
  softhsmPackage = pkgs.softhsm.overrideAttrs (old: {
    postInstall =
      (old.postInstall or "")
      + "\n"
      + ''
        mkdir -p $out/etc
        printf 'directories.tokendir = /var/lib/softhsm/tokens/\nobjectstore.backend = file\nslots.removable = true\n' \
          > $out/etc/softhsm2.conf
      '';
  });
  softhsm = "${softhsmPackage}/lib/softhsm/libsofthsm2.so";

  # A greeter with no screen: it speaks greetd's protocol as a graphical greeter does. Once the
  # test leaves a PIN, it asks greetd for testuser's session, logs each prompt greetd relays from
  # PAM, answers the secret one with the PIN, and starts a session that records its ticket.
  greeterDir = "/run/samba-test-greeter";
  greeterSession = pkgs.writeShellScript "samba-test-greeter-session" ''
    ${pkgs.krb5}/bin/klist > ${greeterDir}/klist 2>&1
    ${pkgs.coreutils}/bin/id -un > ${greeterDir}/id
    exec ${pkgs.coreutils}/bin/sleep 600
  '';
  greeter = pkgs.writeScript "samba-test-greeter" ''
    #!${pkgs.python3}/bin/python3
    import json, os, socket, struct, sys, time

    DIR = "${greeterDir}"
    while not os.path.exists(f"{DIR}/pin"):
        time.sleep(1)
    pin = open(f"{DIR}/pin").read().strip()
    log = open(f"{DIR}/log", "a")
    sock = socket.socket(socket.AF_UNIX)
    sock.connect(os.environ["GREETD_SOCK"])

    def call(request):
        body = json.dumps(request).encode()
        sock.sendall(struct.pack("=I", len(body)) + body)
        size = struct.unpack("=I", sock.recv(4))[0]
        reply = json.loads(sock.recv(size))
        log.write(json.dumps(reply) + "\n")
        log.flush()
        return reply

    reply = call({"type": "create_session", "username": "testuser"})
    while reply["type"] == "auth_message":
        secret = reply["auth_message_type"] in ("secret", "visible")
        reply = call({"type": "post_auth_message_response", "response": pin if secret else None})
    if reply["type"] != "success":
        sys.exit(1)
    # greetd joins cmd into one shell line, so the session is a script of its own.
    reply = call({"type": "start_session", "cmd": ["${greeterSession}"], "env": []})
    sys.exit(0 if reply["type"] == "success" else 1)
  '';
in
checks.nixosTest "client-join" {
  nodes = {
    client =
      { lib, ... }:
      {
        environment.systemPackages = [
          pkgs.openssl
          softhsmPackage
        ];
        imports = [
          ../modules/client.nix
          pair.client
        ];
        networking.hosts.${pair.dcAddress} = [ "dc1.ad.example.com" ];
        # greetd on its own VT; the console sign-ins use tty3 and tty2.
        services.greetd = {
          enable = true;
          settings = {
            default_session.command = "${greeter}";
            terminal.vt = lib.mkForce 7;
          };
        };
        services.samba-dc.client = {
          enable = true;
          join = {
            domainController = "dc1.ad.example.com";
            enable = true;
          };
          kdcs = [ pair.dcAddress ];
          realm = "AD.EXAMPLE.COM";
          smartCard = {
            caFile = "/run/samba-test-client/root.pem";
            enable = true;
            pkcs11Module = softhsm;
          };
        };
        systemd.tmpfiles.rules = [ "d ${greeterDir} 0777 root root -" ];
      };
    dc =
      { lib, ... }:
      {
        environment.systemPackages = [ pki ];
        imports = [ pair.dc ];
        networking.firewall.enable = false;
        services.samba-dc.server = {
          groups.staff = {
            gidNumber = 10100;
            members = [ "testuser" ];
          };
          joinRight.groups = [ "staff" ];
          pkinit = {
            caFile = "/run/samba-test-pkinit/root.pem";
            enable = true;
            kdcCertificate = "/run/samba-test-pkinit/kdc.pem";
            kdcKey = "/run/samba-test-pkinit/kdc.key";
          };
          reconcile.enable = lib.mkForce true;
          users.testuser = {
            certificateFile = "/run/samba-test-pkinit/testuser.pem";
            gidNumber = 10100;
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
    import json
    import re

    PKI = "/run/samba-test-pkinit"
    CLIENT = "/run/samba-test-client"
    MODULE = "${softhsm}"
    PIN = "246810"

    start_all()
    dc.wait_for_unit("samba-dc.service")
    dc.wait_for_open_port(88, "${pair.dcAddress}")

    with subtest("the staff group may create computers"):
        dc.wait_until_succeeds('test "$(systemctl show -p ExecMainExitTimestampMonotonic --value samba-dc-join-right.service)" -gt 0')
        result = dc.succeed("systemctl show -p Result --value samba-dc-join-right.service").strip()
        assert result == "success", f"samba-dc-join-right did not succeed: {result}"
        dc.succeed("journalctl -u samba-dc-join-right.service | grep -F 'the right to create computers in CN=Computers'")

    def copy_to_client(name, mode="0600"):
        client.succeed(f"mkdir -p {CLIENT}")
        client.succeed(f"cat > {CLIENT}/{name} <<'PEM'\n" + dc.succeed(f"cat {PKI}/{name}") + "PEM\n")
        client.succeed(f"chmod {mode} {CLIENT}/{name}")

    copy_to_client("root.pem", "0644")
    copy_to_client("testuser.pem")
    copy_to_client("testuser.key")

    client.succeed("mkdir -p /var/lib/softhsm/tokens")
    client.succeed(f"softhsm2-util --init-token --free --label piv --pin {PIN} --so-pin 13579135")
    client.succeed(f"openssl pkey -in {CLIENT}/testuser.key -outform DER -out {CLIENT}/testuser.key.der")
    client.succeed(f"openssl x509 -in {CLIENT}/testuser.pem -outform DER -out {CLIENT}/testuser.der")
    tool = f"${pkgs.opensc}/bin/pkcs11-tool --module {MODULE} --login --pin {PIN}"
    client.succeed(f"{tool} --write-object {CLIENT}/testuser.key.der --type privkey --id 01 --label testuser")
    client.succeed(f"{tool} --write-object {CLIENT}/testuser.der --type cert --id 01 --label testuser")
    client.succeed(f"rm {CLIENT}/testuser.key {CLIENT}/testuser.key.der")
    # SSSD's krb5_child reads the card as the user who signs in. A card is reached through pcscd;
    # SoftHSM's token is files, which that user must be able to open.
    client.succeed("chmod -R a+rwX /var/lib/softhsm")

    with subtest("before the join: no keytab, and SSSD does not start"):
        client.wait_for_unit("multi-user.target")
        client.fail("test -e /etc/krb5.keytab")
        client.fail("systemctl is-active sssd.service")
        client.fail("getent passwd testuser")

    with subtest("testuser joins the machine with the token's PIN"):
        out = client.succeed(f"printf '%s\\n' {PIN} | samba-dc-join testuser 2>&1")
        print(out)
        client.succeed("test -s /etc/krb5.keytab")
        client.succeed("adcli testjoin --domain=ad.example.com --domain-controller=dc1.ad.example.com")
        client.wait_for_unit("sssd.service")
        computers = dc.succeed("samba-tool computer list -H /var/lib/samba/private/sam.ldb")
        assert "CLIENT$" in computers, computers

    with subtest("SSSD resolves testuser and its group"):
        entry = client.wait_until_succeeds("getent passwd testuser").strip()
        assert entry == "testuser:*:10001:10100:testuser:/home/testuser:/run/current-system/sw/bin/bash", entry
        groups = client.succeed("id -Gn testuser")
        assert "staff" in groups.split(), groups

    # The KDC enforces the mapping at PKINIT; SSSD's rule must give the same value, or a sign-in
    # that picks the user from the card finds nobody.
    with subtest("SSSD's mapping rule gives the DC's altSecurityIdentities"):
        conf = client.succeed("cat /etc/sssd/sssd.conf")
        rules = dict(
            line.split("=", 1) for line in conf.splitlines() if line.startswith(("maprule", "matchrule"))
        )
        cert = client.succeed(f"openssl x509 -in {CLIENT}/testuser.pem -outform DER | base64 -w0").strip()
        out = client.succeed(
            f"sssctl cert-eval-rule {cert} --map='{rules['maprule'].strip()}' --match='{rules['matchrule'].strip()}'"
        )
        mapping = dc.succeed(
            "samba-tool user show testuser --attributes=altSecurityIdentities -H /var/lib/samba/private/sam.ldb"
        ).split("altSecurityIdentities: ", 1)[1].strip()
        # The filter escapes characters such as spaces as \XX, which the directory decodes.
        found = re.search(r"\(altSecurityIdentities=(.*)\)", out)
        assert found, out
        value = re.sub(r"\\([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), found.group(1))
        assert value == mapping, f"SSSD's rule gives {value!r}, the DC holds {mapping!r}"

    with subtest("testuser signs in at the console with the card's PIN"):
        # tty1 is the display manager's once greetd is on, as on a desktop.
        client.send_key("alt-f3")
        client.wait_until_tty_matches("3", "login: ")
        client.send_chars("testuser\n")
        client.wait_until_tty_matches("3", "PIN")
        client.send_chars(f"{PIN}\n")
        client.wait_until_succeeds("pgrep -u testuser bash")
        client.send_chars("klist > /tmp/login-klist; id -un > /tmp/login-id\n")
        client.wait_for_file("/tmp/login-id")
        assert client.succeed("cat /tmp/login-id").strip() == "testuser"
        client.succeed("test -d /home/testuser && test \"$(stat -c %U /home/testuser)\" = testuser")
        client.wait_until_succeeds("grep -F 'krbtgt/AD.EXAMPLE.COM@AD.EXAMPLE.COM' /tmp/login-klist")
        client.send_chars("exit\n")

    with subtest("testuser signs in through greetd with the card's PIN"):
        # Only after the join: the greeter has been waiting for the PIN since boot.
        client.succeed(f"echo {PIN} > ${greeterDir}/pin && chmod 0644 ${greeterDir}/pin")
        client.wait_for_file("${greeterDir}/id")
        assert client.succeed("cat ${greeterDir}/id").strip() == "testuser"
        client.wait_until_succeeds("grep -F 'krbtgt/AD.EXAMPLE.COM@AD.EXAMPLE.COM' ${greeterDir}/klist")
        replies = [json.loads(line) for line in client.succeed("cat ${greeterDir}/log").splitlines()]
        prompts = [m for m in replies if m["type"] == "auth_message"]
        assert prompts and prompts[0]["auth_message_type"] == "secret" and "PIN" in prompts[0]["auth_message"], replies

    # On a second console, so no text from the first sign-in matches.
    with subtest("a wrong PIN at the console is refused"):
        client.send_key("alt-f2")
        client.wait_until_tty_matches("2", "login: ")
        client.send_chars("testuser\n")
        client.wait_until_tty_matches("2", "PIN")
        client.send_chars("000000\n")
        client.wait_until_tty_matches("2", "Login incorrect")
  '';
}
