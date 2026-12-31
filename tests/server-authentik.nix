# authentik on the DC's host (nixosModules.authentik with nix-community/authentik-nix), signed in
# to over Kerberos by a smart-card user. The DC makes the test PKI at boot, as server-pkinit does
# (fixtures/server-pkinit/pki.sh), and the client gets testuser's certificate and key through the
# test driver.
#
# What the test checks, in order:
#   - the DC exports a keytab for HTTP/auth.example.com, mode 0600 root, with AES keys only, and
#     the SPN sits on svc-authentik-http;
#   - authentik applies the blueprint: both sources, the sign-in flow on the default brand, and
#     the passkey stage on its identification stage, and its base URL is https://<hostName>;
#   - authentik's worker logs no critical error as it starts;
#   - the LDAP source syncs testuser and the staff group, and syncs revokeduser (disabled in the
#     declaration) as an inactive user. Administrator, which has no uidNumber, is not synced;
#   - with domain.upnSuffix = "example.com", every synced username is the UPN (testuser@example.com);
#   - testuser, with a PKINIT ticket from its certificate, signs in over SPNEGO and is
#     testuser@example.com, and so it is with a ticket asked for by that enterprise name;
#   - the DC lists example.com in the forest's uPNSuffixes and gives testuser that UPN;
#   - each of oidcApplications is a provider and an application: testuser's session runs the
#     authorization code flow (with PKCE) for the confidential one, the token endpoint takes the
#     secret from its file, and userinfo carries the user's name, mail and groups;
#   - a staff-only application (allowGroups) with offlineAccess off signs testuser in with no
#     refresh token; outsider, signed in over SPNEGO but not in staff, gets no code for it and
#     does get one for the open application;
#   - once outsider is disabled on the DC and the LDAP source has synced, its refresh token is
#     refused;
#   - with no ticket, SPNEGO answers 401; with the Administrator's ticket (no such authentik user,
#     and no enrollment flow), no session is made.
# Passkey sign-in needs a browser and an authenticator, and is not run here.
# checks.nixosTest "server-authentik" gives the check vm-test-run-samba-nix-server-authentik.
{
  authentik-nix,
  checks,
  pkgs,
}:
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

  # A test value, not a secret: the token lets the test script read authentik's API.
  token = "samba-dc-test-bootstrap-token-2026";
  # A test value too: the demo application's client secret.
  oidcSecret = "samba-dc-test-oidc-secret-2026";
in
checks.nixosTest "server-authentik" {
  nodes = {
    client = {
      # Heimdal's kinit for the certificate (MIT's prompts for a password first), and curl, built
      # with MIT's GSS-API, for SPNEGO. MIT reads the Heimdal credential cache.
      environment = {
        etc."samba-test/krb5-pkinit.conf".text = ''
          [libdefaults]
            default_realm = AD.EXAMPLE.COM
            dns_canonicalize_hostname = false
            dns_lookup_kdc = false
            dns_lookup_realm = false
            rdns = false
          [realms]
            AD.EXAMPLE.COM = {
              kdc = ${pair.dcAddress}
              pkinit_anchors = FILE:/run/samba-test-client/root.pem
            }
          [domain_realm]
            auth.example.com = AD.EXAMPLE.COM
        '';
        systemPackages = [
          pkgs.curl
          pkgs.jq
        ];
      };
      imports = [ pair.client ];
      networking.hosts.${pair.dcAddress} = [ "auth.example.com" ];
    };
    dc =
      { lib, ... }:
      {
        environment.systemPackages = [
          pkgs.jq
          pki
        ];
        imports = [
          ../modules/authentik.nix
          authentik-nix.nixosModules.default
          pair.dc
        ];
        networking = {
          firewall.enable = false;
          hosts.${pair.dcAddress} = [ "dc1.ad.example.com" ];
        };
        services = {
          authentik = {
            enable = true;
            environmentFile = "/run/authentik-test/env";
            settings = {
              disable_startup_analytics = true;
              disable_update_check = true;
              error_reporting.enabled = false;
            };
          };
          samba-dc = {
            # The test root signs the DC's LDAPS certificate, which names dc1.ad.example.com. The
            # check matches DNS names only, so the URI names the DC by that name.
            authentik = {
              ldap = {
                caFile = "/var/lib/samba-test/tls/root.pem";
                uri = "ldaps://dc1.ad.example.com";
              };
              # A confidential client, whose code flow the test runs, and a public one.
              oidcApplications = {
                demo = {
                  name = "Demo app";
                  redirectUris = [ "https://app.example.com/callback" ];
                  secretFile = "/run/authentik-test/oidc-demo";
                };
                demo-cli.redirectUris = [ "http://localhost:8400/" ];
                # For staff only, and with no refresh tokens.
                restricted = {
                  allowGroups = [ "staff" ];
                  offlineAccess = false;
                  redirectUris = [ "https://restricted.example.com/callback" ];
                };
              };
            };
            server = {
              authentik = {
                bindPasswordFile = "/var/lib/samba-test/bind-password";
                enable = true;
                hostName = "auth.example.com";
              };
              domain.upnSuffix = "example.com";
              groups.staff = {
                gidNumber = 10100;
                members = [ "testuser" ];
              };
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
                revokeduser = {
                  certificateFile = "/run/samba-test-pkinit/revokeduser.pem";
                  disabled = true;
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
          };
        };
        systemd.services = {
          # authentik's secret key and the test's API token, written at boot outside the store.
          authentik-test-env = {
            before = [
              "authentik-migrate.service"
              "authentik-worker.service"
              "authentik.service"
            ];
            description = "Test-only authentik environment file";
            requiredBy = [ "authentik-migrate.service" ];
            script = ''
              install -d -m 0700 /run/authentik-test
              umask 077
              {
                printf 'AUTHENTIK_SECRET_KEY=%s\n' "$(head -c 48 /dev/urandom | base64 -w0)"
                printf 'AUTHENTIK_BOOTSTRAP_TOKEN=%s\n' '${token}'
              } > /run/authentik-test/env
              printf '%s\n' '${oidcSecret}' > /run/authentik-test/oidc-demo
            '';
            serviceConfig = {
              RemainAfterExit = true;
              Type = "oneshot";
            };
          };
          samba-test-pki = {
            before = [ "samba-dc.service" ];
            description = "Test-only PKI: a root CA, the KDC and user certificates";
            requiredBy = [ "samba-dc.service" ];
            serviceConfig = {
              # The users sign in as <login>@example.com (domain.upnSuffix), so their certificates name it.
              Environment = "SAMBA_TEST_UPN_DOMAIN=example.com";
              ExecStart = "${pki}/bin/samba-test-pki init";
              RemainAfterExit = true;
              Type = "oneshot";
            };
            wantedBy = [ "multi-user.target" ];
          };
        };
        # Samba, PostgreSQL, and authentik's server and worker.
        virtualisation = {
          cores = lib.mkForce 4;
          diskSize = lib.mkForce 8192;
          memorySize = lib.mkForce 6144;
        };
      };
  };
  testScript = ''
    import base64
    import hashlib
    import json
    import urllib.parse

    PKI = "/run/samba-test-pkinit"
    CLIENT = "/run/samba-test-client"
    REALM = "AD.EXAMPLE.COM"
    KRB5 = "KRB5_CONFIG=/etc/samba-test/krb5-pkinit.conf"
    KEYTAB = "/var/lib/samba/private/authentik/http.keytab"
    BASE = "http://auth.example.com:9000"
    API = "http://127.0.0.1:9000/api/v3"
    TOKEN = "${token}"

    start_all()
    dc.wait_for_unit("samba-dc.service")
    dc.wait_for_unit("samba-dc-configure.service")
    dc.wait_until_succeeds('test "$(systemctl show -p ExecMainExitTimestampMonotonic --value samba-dc-reconcile.service)" -gt 0')
    result = dc.succeed("systemctl show -p Result --value samba-dc-reconcile.service").strip()
    assert result == "success", f"the reconciler did not succeed: {result}"

    with subtest("the DC exports the HTTP keytab, AES only"):
        dc.succeed(f"test \"$(stat -c '%a %U' {KEYTAB})\" = '600 root'")
        keys = dc.succeed(f"${pkgs.krb5}/bin/klist -k -e {KEYTAB}")
        assert f"HTTP/auth.example.com@{REALM}" in keys, keys
        assert "aes256-cts" in keys, keys
        assert "arcfour" not in keys and "rc4" not in keys.lower(), keys
        dc.succeed("samba-tool spn list svc-authentik-http | grep -F 'HTTP/auth.example.com'")
        # A second run changes nothing it should not: the keytab is exported again and still valid.
        dc.succeed("systemctl restart samba-dc-configure.service")
        dc.succeed(f"${pkgs.krb5}/bin/klist -k {KEYTAB} | grep -F 'HTTP/auth.example.com@{REALM}'")

    def api(path):
        return json.loads(dc.succeed(f"curl -sf -H 'Authorization: Bearer {TOKEN}' '{API}{path}'"))

    def api_ready(path, test):
        dc.wait_until_succeeds(
            f"curl -sf -H 'Authorization: Bearer {TOKEN}' '{API}{path}' | jq -e '{test}'",
            timeout=900,
        )

    dc.wait_for_unit("authentik.service")
    dc.wait_for_unit("authentik-worker.service")
    dc.wait_for_open_port(9000)

    with subtest("authentik applies the blueprint"):
        api_ready("/sources/kerberos/samba-dc-kerberos/", ".realm == \"AD.EXAMPLE.COM\"")
        api_ready("/sources/ldap/samba-dc-ldap/", ".slug == \"samba-dc-ldap\"")
        flow = api("/flows/instances/samba-dc-authentication/")
        api_ready("/core/brands/?domain=authentik-default", f".results[0].flow_authentication == \"{flow['pk']}\"")
        stage = api("/stages/identification/?name=samba-dc-identification")["results"][0]
        assert stage["webauthn_stage"] is not None, stage
        assert len(stage["sources"]) == 1, stage
        setup = api("/stages/authenticator/webauthn/?name=samba-dc-passkey-setup")["results"][0]
        assert setup["resident_key_requirement"] == "required", setup
        assert setup["user_verification"] == "required", setup
        # The status follows the objects: the task records it once it has applied them all.
        api_ready("/managed/blueprints/?search=nixos-samba-dc", '.results | length > 0 and all(.status == "successful")')
        # authentik does not start without one: the module's default filled it.
        base_url = api("/admin/settings/")["base_url"]
        assert base_url.rstrip("/") == "https://auth.example.com", base_url

    with subtest("the worker starts with no critical error"):
        # It has booted: it applied the blueprint.
        journal = dc.succeed("journalctl -u authentik-worker.service --no-pager -o cat")
        critical = [line for line in journal.splitlines() if '"level": "critical"' in line]
        assert not critical, critical

    with subtest("the LDAP source syncs the declared users and groups"):
        api_ready("/core/users/?username=testuser@example.com", ".results | length == 1")
        api_ready("/core/users/?username=revokeduser@example.com", ".results | length == 1")
        testuser = api("/core/users/?username=testuser@example.com")["results"][0]
        assert testuser["is_active"], testuser
        assert testuser["email"] == "testuser@example.com", testuser
        revoked = api("/core/users/?username=revokeduser@example.com")["results"][0]
        assert not revoked["is_active"], f"a disabled account was synced as active: {revoked}"
        assert api("/core/users/?username=Administrator")["results"] == [], "Administrator was synced"
        # Memberships sync in their own task, after the groups: wait for them, not just the group.
        api_ready(
            "/core/groups/?name=staff&include_users=true",
            '[.results[0].users_obj[]?.username] == ["testuser@example.com"]',
        )

    # The client's root CA and testuser's certificate and key, through the test driver.
    def copy_to_client(name, mode="0600"):
        client.succeed(f"mkdir -p {CLIENT}")
        client.succeed(f"cat > {CLIENT}/{name} <<'PEM'\n" + dc.succeed(f"cat {PKI}/{name}") + "PEM\n")
        client.succeed(f"chmod {mode} {CLIENT}/{name}")

    copy_to_client("root.pem", "0644")
    copy_to_client("testuser.pem")
    copy_to_client("testuser.key")
    copy_to_client("outsider.pem")
    copy_to_client("outsider.key")

    def spnego_session(jar, ccache):
        """Run the SPNEGO source and then the flow it hands over to, as the flow interface does.
        Returns the HTTP status of the SPNEGO step and the user the session belongs to, or None."""
        env = f"{KRB5} KRB5CCNAME={ccache}"
        out = client.succeed(
            f"{env} curl -s -L --negotiate -u : -c {jar} -b {jar} -o /dev/null "
            f"-w '%{{http_code}} %{{url_effective}}' {BASE}/source/kerberos/samba-dc-kerberos/"
        ).strip()
        code, url = out.split(" ", 1)
        if code != "200":
            return code, None
        parsed = urllib.parse.urlparse(url)
        slug = parsed.path.rstrip("/").split("/")[-1]
        query = urllib.parse.quote(parsed.query, safe="")
        # The executor answers each stage with a challenge, and a redirect once the flow is done.
        for _ in range(5):
            out = client.succeed(
                f"curl -s -c {jar} -b {jar} -o /tmp/step.json -w '%{{http_code}}' "
                f"'{BASE}/api/v3/flows/executor/{slug}/?query={query}'"
            ).strip()
            if out == "302":
                break
            step = json.loads(client.succeed("cat /tmp/step.json"))
            if step.get("component") == "xak-flow-redirect":
                break
            if step.get("component") in ("ak-stage-access-denied", "ak-stage-flow-error"):
                return code, None
        status, body = client.execute(f"curl -sf -b {jar} '{BASE}/api/v3/core/users/me/'")
        if status != 0:
            return code, None
        return code, json.loads(body)["user"]["username"]

    with subtest("testuser signs in over SPNEGO with a ticket from its certificate"):
        client.succeed(
            f"{KRB5} KRB5CCNAME=/tmp/krb5cc-testuser ${pkgs.heimdal}/bin/kinit "
            f"--pk-user=FILE:{CLIENT}/testuser.pem,{CLIENT}/testuser.key testuser@{REALM} < /dev/null"
        )
        code, user = spnego_session("/tmp/jar-testuser", "/tmp/krb5cc-testuser")
        assert code == "200", f"SPNEGO answered {code}"
        assert user == "testuser@example.com", f"the session belongs to {user}"

    with subtest("the DC lists the UPN suffix and gives each user its UPN"):
        suffixes = dc.succeed(
            "ldbsearch -H /var/lib/samba/private/sam.ldb -b CN=Partitions,CN=Configuration,DC=ad,DC=example,DC=com "
            "-s base uPNSuffixes"
        )
        assert "uPNSuffixes: example.com" in suffixes, suffixes
        upn = dc.succeed(
            "samba-tool user show testuser --attributes=userPrincipalName -H /var/lib/samba/private/sam.ldb"
        )
        assert "userPrincipalName: testuser@example.com" in upn, upn

    with subtest("testuser signs in by its email address, an enterprise name, and is the same user"):
        client.succeed(
            f"{KRB5} KRB5CCNAME=/tmp/krb5cc-enterprise ${pkgs.heimdal}/bin/kinit --enterprise "
            f"--pk-user=FILE:{CLIENT}/testuser.pem,{CLIENT}/testuser.key testuser@example.com < /dev/null"
        )
        code, user = spnego_session("/tmp/jar-enterprise", "/tmp/krb5cc-enterprise")
        assert code == "200", f"SPNEGO answered {code}"
        assert user == "testuser@example.com", f"the session belongs to {user}"

    with subtest("authentik has a provider and an application for each OIDC application"):
        demo = api("/providers/oauth2/?client_id=demo")["results"]
        assert len(demo) == 1, demo
        demo = demo[0]
        assert demo["client_type"] == "confidential", demo
        assert demo["client_secret"] == "${oidcSecret}", "the client secret is not the file's"
        assert sorted(demo["grant_types"]) == ["authorization_code", "refresh_token"], demo
        assert [u["url"] for u in demo["redirect_uris"]] == ["https://app.example.com/callback"], demo
        cli = api("/providers/oauth2/?client_id=demo-cli")["results"][0]
        assert cli["client_type"] == "public", cli
        for slug in ("demo", "demo-cli"):
            app = api(f"/core/applications/{slug}/")
            assert app["provider"] is not None, app
        assert api("/core/applications/demo/")["name"] == "Demo app"

    with subtest("testuser signs in to the demo application, with its groups"):
        redirect = "https://app.example.com/callback"
        verifier = "samba-dc-test-pkce-verifier-0123456789-abcdefghijklmnop"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = urllib.parse.urlencode({
            "client_id": "demo",
            "response_type": "code",
            "redirect_uri": redirect,
            "scope": "openid profile email offline_access",
            "state": "s1",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        jar = "/tmp/jar-testuser"
        to = client.succeed(
            f"curl -s -b {jar} -c {jar} -o /dev/null -w '%{{redirect_url}}' '{BASE}/application/o/authorize/?{params}'"
        ).strip()
        # authentik hands the authorization to its flow; the executor answers with the redirect.
        for _ in range(5):
            if to.startswith(redirect):
                break
            parsed = urllib.parse.urlparse(to)
            slug = parsed.path.rstrip("/").split("/")[-1]
            query = urllib.parse.quote(parsed.query, safe="")
            client.succeed(
                f"curl -s -b {jar} -c {jar} -o /tmp/authz.json '{BASE}/api/v3/flows/executor/{slug}/?query={query}'"
            )
            step = json.loads(client.succeed("cat /tmp/authz.json"))
            assert step.get("component") == "xak-flow-redirect", step
            to = step["to"]
        assert to.startswith(redirect), f"no redirect to the application: {to}"
        answer = urllib.parse.parse_qs(urllib.parse.urlparse(to).query)
        assert answer["state"] == ["s1"], answer
        code = answer["code"][0]
        tokens = json.loads(client.succeed(
            f"curl -sf -u demo:${oidcSecret} -d grant_type=authorization_code -d code={code} "
            f"--data-urlencode redirect_uri={redirect} -d code_verifier={verifier} "
            f"'{BASE}/application/o/token/'"
        ))
        assert tokens.get("id_token") and tokens.get("refresh_token"), tokens
        info = json.loads(client.succeed(
            f"curl -sf -H 'Authorization: Bearer {tokens['access_token']}' '{BASE}/application/o/userinfo/'"
        ))
        assert info["preferred_username"] == "testuser@example.com", info
        assert info["email"] == "testuser@example.com", info
        # From the directory, so it is verified: an application may match accounts by it.
        assert info["email_verified"] is True, info
        assert "staff" in info["groups"], info
        # The secret is checked: a wrong one gets no token.
        client.fail(
            f"curl -sf -u demo:wrong -d grant_type=refresh_token -d refresh_token={tokens['refresh_token']} "
            f"'{BASE}/application/o/token/'"
        )

    def code_flow(jar, client_id, redirect, secret=None):
        """Run the authorization code flow with PKCE in the session of jar. Returns the token
        endpoint's answer, or None when authentik issues no code (the application refused)."""
        verifier = "samba-dc-test-pkce-verifier-0123456789-" + client_id.ljust(16, "x")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = urllib.parse.urlencode({
            "client_id": client_id,
            "response_type": "code",
            "redirect_uri": redirect,
            "scope": "openid profile email offline_access",
            "state": "s2",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        to = client.succeed(
            f"curl -s -b {jar} -c {jar} -o /dev/null -w '%{{redirect_url}}' '{BASE}/application/o/authorize/?{params}'"
        ).strip()
        for _ in range(5):
            if not to or to.startswith(redirect):
                break
            parsed = urllib.parse.urlparse(to)
            slug = parsed.path.rstrip("/").split("/")[-1]
            query = urllib.parse.quote(parsed.query, safe="")
            client.succeed(
                f"curl -s -b {jar} -c {jar} -o /tmp/authz.json '{BASE}/api/v3/flows/executor/{slug}/?query={query}'"
            )
            step = json.loads(client.succeed("cat /tmp/authz.json"))
            print(client_id, step.get("component"))
            if step.get("component") != "xak-flow-redirect":
                return None
            to = step["to"]
        if not to.startswith(redirect):
            return None
        answer = urllib.parse.parse_qs(urllib.parse.urlparse(to).query)
        if "code" not in answer:
            return None
        auth = f"-u {client_id}:{secret}" if secret else f"-d client_id={client_id}"
        return json.loads(client.succeed(
            f"curl -sf {auth} -d grant_type=authorization_code -d code={answer['code'][0]} "
            f"--data-urlencode redirect_uri={redirect} -d code_verifier={verifier} "
            f"'{BASE}/application/o/token/'"
        ))

    def refresh(client_id, secret, token):
        return client.execute(
            f"curl -sf -u {client_id}:{secret} -d grant_type=refresh_token -d refresh_token={token} "
            f"'{BASE}/application/o/token/'"
        )[0] == 0

    with subtest("a staff-only application signs testuser in, with no refresh token"):
        app = api("/providers/oauth2/?client_id=restricted")["results"][0]
        assert app["grant_types"] == ["authorization_code"], app
        tokens = code_flow("/tmp/jar-testuser", "restricted", "https://restricted.example.com/callback")
        assert tokens and tokens.get("access_token"), tokens
        assert not tokens.get("refresh_token"), f"offlineAccess is off, yet: {tokens}"

    with subtest("outsider signs in over SPNEGO, and only the open application lets it in"):
        api_ready("/core/users/?username=outsider@example.com", ".results | length == 1")
        client.succeed(
            f"{KRB5} KRB5CCNAME=/tmp/krb5cc-outsider ${pkgs.heimdal}/bin/kinit "
            f"--pk-user=FILE:{CLIENT}/outsider.pem,{CLIENT}/outsider.key outsider@{REALM} < /dev/null"
        )
        code, user = spnego_session("/tmp/jar-outsider", "/tmp/krb5cc-outsider")
        assert user == "outsider@example.com", (code, user)
        assert code_flow("/tmp/jar-outsider", "restricted", "https://restricted.example.com/callback") is None, (
            "outsider is not in staff, yet got a code for the staff-only application"
        )
        outsider_tokens = code_flow("/tmp/jar-outsider", "demo", "https://app.example.com/callback", "${oidcSecret}")
        assert outsider_tokens and outsider_tokens.get("refresh_token"), outsider_tokens
        assert refresh("demo", "${oidcSecret}", outsider_tokens["refresh_token"])

    # A disabled account becomes an inactive authentik user at the LDAP source's next sync, which
    # saving the source starts. A refresh token issued before must then stop working.
    with subtest("a refresh token stops working once its user is disabled"):
        dc.succeed("samba-tool user disable outsider -H /var/lib/samba/private/sam.ldb")
        # Saved again on each try: a sync requested while another runs is skipped.
        dc.wait_until_succeeds(
            f"curl -sf -X PATCH -H 'Authorization: Bearer {TOKEN}' -H 'Content-Type: application/json' "
            f"-d '{{\"enabled\": true}}' '{API}/sources/ldap/samba-dc-ldap/' >/dev/null && sleep 5 && "
            f"curl -sf -H 'Authorization: Bearer {TOKEN}' '{API}/core/users/?username=outsider@example.com' "
            "| jq -e '.results[0].is_active == false'",
            timeout=300,
        )
        assert not refresh("demo", "${oidcSecret}", outsider_tokens["refresh_token"]), (
            "authentik still refreshes the tokens of a deactivated user"
        )

    with subtest("no ticket: SPNEGO answers 401"):
        code, user = spnego_session("/tmp/jar-none", "/tmp/krb5cc-none")
        assert code == "401" and user is None, (code, user)

    with subtest("a principal with no authentik user gets no session"):
        admin_password = dc.succeed("cat /var/lib/samba-test/admin-password").strip()
        client.succeed(
            f"printf '%s\\n' '{admin_password}' | {KRB5} KRB5CCNAME=/tmp/krb5cc-admin kinit administrator@{REALM}"
        )
        code, user = spnego_session("/tmp/jar-admin", "/tmp/krb5cc-admin")
        assert user is None, f"the Administrator's principal got a session as {user}"
  '';
}
