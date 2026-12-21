# SSH between two domain machines with the user's Kerberos ticket (nixosModules.client's ssh),
# against a PKINIT DC, with SoftHSM standing in for the card as in client-join.
#
#   laptop (ssh.client, delegate): kinit with the card -> ssh, no prompt
#   desktop (join, ssh.server, allowGroups = staff): sshd checks the ticket with its keytab
#   dc: testuser in staff, outsider not; desktop trusted for delegation (delegation.hosts)
#
# What the test checks, in order:
#   - before the join, the strict PAM account rule leaves a local user alone (SSSD not running);
#   - testuser joins the desktop with the card; the keytab holds host/ for the Tailscale-style
#     name (join.extraHostNames); samba-dc-delegation then trusts DESKTOP$ for delegation;
#   - PAM's account stage: testuser passes, a local user passes, and outsider, a domain user
#     outside staff, is refused although a local account of the same name exists;
#   - testuser's ssh from the laptop needs no prompt; the laptop holds a ticket for the desktop
#     marked ok-as-delegate, and the session has a forwarded TGT, removed when it ends;
#   - with the trust taken away, no TGT is forwarded; samba-dc-delegation puts it back;
#   - sshd offers neither password nor keyboard-interactive sign-in;
#   - outsider holds a ticket, and ssh still refuses it;
#   - ssh by the extra name signs in through its own principal;
#   - a TGT taken before testuser is disabled gets no new ticket to the desktop.
# checks.nixosTest "client-ssh" gives the check vm-test-run-samba-nix-client-ssh.
{ pkgs, checks }:
let
  pair = import ./server-pair.nix { inherit pkgs; };
  card = import ./client-card.nix { inherit pkgs; };
  inherit (card) pki softhsm softhsmPackage;

  realm = "AD.EXAMPLE.COM";
  desktop = "desktop.ad.example.com";
  tailnetName = "desktop.tailnet.test";

  # What every machine of the realm shares: the DC by name, the KDC by address, and the card.
  clientBase = {
    environment.systemPackages = [
      pkgs.openssl
      softhsmPackage
    ];
    networking.hosts.${pair.dcAddress} = [ "dc1.ad.example.com" ];
    networking.hosts.${pair.secondClientAddress} = [
      desktop
      tailnetName
    ];
    services.samba-dc.client = {
      enable = true;
      kdcs = [ pair.dcAddress ];
      inherit realm;
      smartCard = {
        caFile = "/run/samba-test-client/root.pem";
        enable = true;
        pkcs11Module = softhsm;
      };
    };
  };
in
checks.nixosTest "client-ssh" {
  nodes = {
    dc =
      { lib, ... }:
      {
        environment.systemPackages = [ pki ];
        imports = [ pair.dc ];
        networking.firewall.enable = false;
        services.samba-dc.server = {
          delegation.hosts = [ "desktop" ];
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
          users = {
            outsider = {
              certificateFile = "/run/samba-test-pkinit/outsider.pem";
              gidNumber = 10003;
              mail = "outsider@example.com";
              uidNumber = 10003;
            };
            testuser = {
              certificateFile = "/run/samba-test-pkinit/testuser.pem";
              gidNumber = 10100;
              mail = "testuser@example.com";
              uidNumber = 10001;
            };
          };
        };
        systemd.services.samba-test-pki = card.pkiService;
        # Three machines on one runner: the DC needs less than server-vm gives it.
        virtualisation.memorySize = lib.mkForce 2048;
      };
    desktop = {
      environment.systemPackages = [ pkgs.pamtester ];
      imports = [
        ../modules/client.nix
        (pair.clientAt pair.secondClientAddress)
        clientBase
      ];
      services.samba-dc.client = {
        join = {
          allowGroups = [ "staff" ];
          domainController = "dc1.ad.example.com";
          enable = true;
          extraHostNames = [ tailnetName ];
        };
        ssh.server.enable = true;
      };
      users.users = {
        # A local account to sign in with, and one that shares outsider's name.
        localadmin.isNormalUser = true;
        outsider = {
          isNormalUser = true;
          uid = 2003;
        };
      };
    };
    laptop = {
      imports = [
        ../modules/client.nix
        pair.client
        clientBase
      ];
      services.samba-dc.client.ssh.client = {
        delegate = true;
        enable = true;
        hostPatterns = [
          "*.ad.example.com"
          "*.tailnet.test"
        ];
      };
    };
  };
  testScript = ''
    import shlex

    ${card.script}

    REALM = "${realm}"
    DESKTOP = "${desktop}"
    TAILNET = "${tailnetName}"
    SSH = "ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    SAM = "/var/lib/samba/private/sam.ldb"
    UF_TRUSTED_FOR_DELEGATION = 0x80000


    def kinit(user, cc):
        """A TGT for user from the laptop's token, picked by its label: the PIN alone, no password."""
        identity = f"PKCS11:module_name={MODULE}:certlabel={user}"
        laptop.succeed(
            f"printf '%s\\n' {PIN} | KRB5CCNAME=FILE:{cc} kinit -X X509_user_identity={identity} {user}@{REALM}"
        )


    def ssh(user, host, cc, command="true"):
        return f"KRB5CCNAME=FILE:{cc} {SSH} {user}@{host} {shlex.quote(command)}"


    # What a session on the desktop reports: who it is, its credential cache, and that cache.
    SESSION = 'id -un; echo "cache=$KRB5CCNAME"; klist -f 2>&1 || true'


    def ticket_flags(tickets, principal):
        """The flags klist -f shows for principal's ticket. A service ticket got through a
        referral is listed with an empty realm (host/name@), so the realm is not matched."""
        lines = tickets.splitlines()
        at = next(i for i, line in enumerate(lines) if line.split()[-1:] and line.split()[-1].startswith(principal + "@"))
        return next(line for line in lines[at + 1 :] if "Flags:" in line).split("Flags:", 1)[1].strip()


    def trusted():
        out = dc.succeed(f"ldbsearch -H {SAM} '(sAMAccountName=DESKTOP$)' userAccountControl")
        uac = int(out.split("userAccountControl: ", 1)[1].split()[0])
        return bool(uac & UF_TRUSTED_FOR_DELEGATION)


    start_all()
    dc.wait_for_unit("samba-dc.service")
    dc.wait_for_open_port(88, "${pair.dcAddress}")
    dc.wait_until_succeeds('test "$(systemctl show -p ExecMainExitTimestampMonotonic --value samba-dc-join-right.service)" -gt 0')

    load_card(laptop, "testuser", "01")
    load_card(laptop, "outsider", "02")
    load_card(desktop, "testuser", "01")

    with subtest("before the join, a local user passes PAM's account stage"):
        desktop.wait_for_unit("multi-user.target")
        desktop.fail("systemctl is-active sssd.service")
        desktop.succeed("pamtester sshd localadmin acct_mgmt")

    with subtest("testuser joins the desktop, with the extra host name"):
        print(desktop.succeed(f"printf '%s\\n' {PIN} | samba-dc-join testuser 2>&1"))
        desktop.wait_for_unit("sssd.service")
        desktop.wait_until_succeeds("getent passwd testuser")
        keytab = desktop.succeed("klist -k /etc/krb5.keytab")
        print(keytab)
        assert f"host/{DESKTOP}@{REALM}" in keytab, keytab
        assert f"host/{TAILNET}@{REALM}" in keytab, keytab
        spns = dc.succeed(f"ldbsearch -H {SAM} '(sAMAccountName=DESKTOP$)' servicePrincipalName")
        assert f"host/{TAILNET}" in spns, spns

    with subtest("the DC trusts the desktop for delegation once it has joined"):
        assert not trusted(), "DESKTOP$ was trusted before samba-dc-delegation ran"
        dc.succeed("systemctl restart samba-dc-delegation.service")
        assert trusted(), "samba-dc-delegation did not trust DESKTOP$"

    with subtest("PAM's account stage: SSSD's answer is final"):
        desktop.wait_for_unit("sshd.service")
        desktop.succeed("pamtester sshd testuser acct_mgmt")
        desktop.succeed("pamtester sshd localadmin acct_mgmt")
        # outsider resolves to the local account, but SSSD knows the domain user and refuses it.
        assert desktop.succeed("id -u outsider").strip() == "2003"
        desktop.fail("pamtester sshd outsider acct_mgmt")

    with subtest("testuser signs in to the desktop with its ticket, and the TGT goes along"):
        kinit("testuser", "/tmp/cc-testuser")
        flags = laptop.succeed("KRB5CCNAME=FILE:/tmp/cc-testuser klist -f")
        print(flags)
        session = laptop.succeed(ssh("testuser", DESKTOP, "/tmp/cc-testuser", SESSION))
        print(session)
        lines = session.splitlines()
        assert lines[0] == "testuser", session
        assert f"krbtgt/{REALM}@{REALM}" in session, f"no TGT was forwarded: {session}"
        cache = lines[1].removeprefix("cache=").removeprefix("FILE:")
        assert cache, session
        # The session has ended: GSSAPICleanupCredentials removed the forwarded TGT.
        desktop.wait_until_fails(f"test -e {cache}")
        desktop.succeed("test -d /home/testuser")
        tickets = laptop.succeed("KRB5CCNAME=FILE:/tmp/cc-testuser klist -f")
        print(tickets)
        # O is ok-as-delegate: the KDC trusts the desktop for delegation.
        assert "O" in ticket_flags(tickets, f"host/{DESKTOP}"), tickets

    with subtest("without the DC's trust, no TGT is forwarded"):
        dc.succeed(f"samba-tool delegation for-any-service 'DESKTOP$' off -H {SAM}")
        assert not trusted()
        kinit("testuser", "/tmp/cc-untrusted")
        session = laptop.succeed(ssh("testuser", DESKTOP, "/tmp/cc-untrusted", SESSION))
        print(session)
        assert session.splitlines()[0] == "testuser", session
        assert "krbtgt/" not in session, f"a TGT was forwarded to an untrusted host: {session}"
        # The host is still listed, so the unit trusts it again.
        dc.succeed("systemctl restart samba-dc-delegation.service")
        assert trusted()

    with subtest("sshd offers no password sign-in"):
        config = desktop.succeed("sshd -T -f /etc/ssh/sshd_config").lower()
        assert "passwordauthentication no" in config, config
        assert "kbdinteractiveauthentication no" in config, config
        laptop.fail(
            f"{SSH} -o PreferredAuthentications=password,keyboard-interactive testuser@{DESKTOP} true"
        )

    with subtest("outsider has a ticket, and ssh refuses it"):
        kinit("outsider", "/tmp/cc-outsider")
        laptop.fail(ssh("outsider", DESKTOP, "/tmp/cc-outsider", "id -un"))
        desktop.wait_until_succeeds("journalctl -u sshd.service | grep -F 'Access denied for user outsider by PAM account configuration'")

    with subtest("ssh by the extra host name uses its own principal"):
        session = laptop.succeed(ssh("testuser", TAILNET, "/tmp/cc-testuser", "id -un"))
        assert session.strip() == "testuser", session
        tickets = laptop.succeed("KRB5CCNAME=FILE:/tmp/cc-testuser klist")
        assert f"host/{TAILNET}@" in tickets, tickets

    with subtest("a disabled user's TGT gets no new ticket"):
        kinit("testuser", "/tmp/cc-revoked")
        dc.succeed(f"samba-tool user disable testuser -H {SAM}")
        laptop.fail(f"KRB5CCNAME=FILE:/tmp/cc-revoked kvno host/{DESKTOP}@{REALM}")
        laptop.fail(ssh("testuser", DESKTOP, "/tmp/cc-revoked"))
  '';
}
