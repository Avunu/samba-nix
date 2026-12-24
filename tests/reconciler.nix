# The reconciler against a live domain controller. The
# directory is declared through services.samba-dc.server, and the reconciler reads the same
# declaration as JSON. The test checks:
#   - the first run applies the changes the declaration needs, and reports each one
#   - a second run writes nothing and exits 0
#   - the POSIX attributes read back as set (no --use-rfc2307 at provision)
#   - group members and memberUid are right
#   - the disabled user has the disabled flag
#   - a dry run reports one pending change, writes nothing, and exits 2
#   - the admin password appears in no output, error text, journal or smb.conf
#
# The DC is brought up the way modules/server.nix expects: a dummy address for hostIp, a
# self-signed certificate under private/tls (acme is off here), and an admin password file
# generated at boot, so no secret is written to the Nix store. Only the privileged ldapi
# socket is used.
{
  pkgs,
  checks,
  samba ? import ../lib/samba.nix { inherit pkgs; },
}:

let
  inherit (pkgs) lib;

  reconciler = import ../lib/reconciler.nix { inherit pkgs samba; };

  base = "DC=ad,DC=example,DC=com";

  # The declaration, in the shape of the module options and the config contract.
  declared = {
    baseDn = base;
    groups = [
      {
        description = "Full sudo";
        gidNumber = 10001;
        members = [ "alice" ];
        name = "admins";
      }
      {
        description = "All staff";
        gidNumber = 10002;
        members = [
          "alice"
          "bob"
        ];
        name = "staff";
      }
    ];
    schema = 1;
    users = [
      {
        disabled = false;
        displayName = "Alice Example";
        gidNumber = 10002;
        groups = [
          "admins"
          "staff"
        ];
        ipPhone = "101";
        loginShell = "/bin/bash";
        mail = "alice@example.com";
        name = "alice";
        telephoneNumber = "+15555550101";
        uidNumber = 10001;
        unixHome = "/home/alice";
      }
      {
        disabled = false;
        displayName = "Bob Example";
        gidNumber = 10002;
        groups = [ "staff" ];
        loginShell = "/bin/bash";
        mail = "bob@example.com";
        name = "bob";
        uidNumber = 10003;
        unixHome = "/home/bob";
      }
      {
        disabled = true;
        displayName = "Carol Example";
        gidNumber = 10002;
        groups = [ ];
        loginShell = "/run/current-system/sw/bin/nologin";
        mail = "carol@example.com";
        name = "carol";
        uidNumber = 10004;
        unixHome = "/home/carol";
      }
    ];
    usersOu = "OU=Staff,${base}";
  };

  # The same data as module options: each entry keyed by its name.
  groupOptions = lib.listToAttrs (
    map (group: lib.nameValuePair group.name (removeAttrs group [ "name" ])) declared.groups
  );
  userOptions = lib.listToAttrs (
    map (user: lib.nameValuePair user.name (removeAttrs user [ "name" ])) declared.users
  );

  # The JSON the reconciler reads. The second copy moves bob's mail, for the dry run.
  directoryJson = pkgs.writeText "directory.json" (builtins.toJSON declared);
  mailChangedJson = pkgs.writeText "directory-mail.json" (
    builtins.toJSON (
      declared
      // {
        users = map (
          user: if user.name == "bob" then user // { mail = "bob@example.org"; } else user
        ) declared.users;
      }
    )
  );

  # What the directory should hold once the first run has applied the declaration.
  expected = {
    disabled = map (user: user.name) (lib.filter (user: user.disabled) declared.users);
    groups = lib.listToAttrs (
      map (
        group:
        lib.nameValuePair group.name {
          description = [ group.description ];
          gidNumber = [ (toString group.gidNumber) ];
          memberUid = lib.sort (a: b: a < b) group.members;
        }
      ) declared.groups
    );
    users = lib.listToAttrs (
      map (
        user:
        lib.nameValuePair user.name {
          displayName = [ user.displayName ];
          gecos = [ user.displayName ];
          gidNumber = [ (toString user.gidNumber) ];
          ipPhone = lib.optional (user ? ipPhone) user.ipPhone;
          loginShell = [ user.loginShell ];
          mail = [ user.mail ];
          telephoneNumber = lib.optional (user ? telephoneNumber) user.telephoneNumber;
          uidNumber = [ (toString user.uidNumber) ];
          unixHomeDirectory = [ user.unixHome ];
        }
      ) declared.users
    );
  };
  expectedJson = pkgs.writeText "expected.json" (builtins.toJSON expected);

  # Reads the directory back over the privileged socket, with the DC's own bindings. It
  # prints one JSON object.
  readbackPy = pkgs.writeText "readback.py" ''
    import json
    import sys
    from urllib.parse import quote

    import ldb
    from samba.auth import system_session
    from samba.credentials import Credentials
    from samba.param import LoadParm
    from samba.samdb import SamDB

    conf, base = sys.argv[1], sys.argv[2]
    lp = LoadParm()
    lp.load(conf)
    creds = Credentials()
    creds.guess(lp)
    url = "ldapi://" + quote(lp.get("private dir") + "/ldap_priv/ldapi", safe="")
    db = SamDB(url=url, session_info=system_session(), credentials=creds, lp=lp)

    USER_ATTRS = [
        "displayName",
        "gecos",
        "gidNumber",
        "ipPhone",
        "loginShell",
        "mail",
        "telephoneNumber",
        "uidNumber",
        "unixHomeDirectory",
        "userAccountControl",
    ]
    GROUP_ATTRS = ["description", "gidNumber", "member", "memberUid"]


    def text(item):
        return item.decode() if isinstance(item, bytes) else str(item)


    def values(msg, attr):
        if attr not in msg:
            return []
        return sorted(text(item) for item in msg[attr])


    def find(name, objectclass, attrs):
        res = db.search(
            base=base,
            scope=ldb.SCOPE_SUBTREE,
            expression="(&(objectClass=%s)(sAMAccountName=%s))" % (objectclass, name),
            attrs=attrs,
        )
        return res[0]


    out = {"users": {}, "groups": {}}
    for name in ["alice", "bob", "carol"]:
        msg = find(name, "user", USER_ATTRS)
        out["users"][name] = {attr: values(msg, attr) for attr in USER_ATTRS}
    for name in ["admins", "staff"]:
        msg = find(name, "group", GROUP_ATTRS)
        out["groups"][name] = {attr: values(msg, attr) for attr in GROUP_ATTRS}
    print(json.dumps(out, sort_keys=True))
  '';

  readback = pkgs.writeShellScriptBin "samba-test-python" ''
    export PYTHONPATH=${lib.escapeShellArg reconciler.passthru.sambaPythonPath}
    exec ${reconciler.passthru.interpreter}/bin/python3 "$@"
  '';

  # Stands in for the address, certificate and admin password the DC needs. The secret
  # is generated here, at boot, and lives only under /run.
  fixtures = {
    # Before provisioning too: it reads the admin password file that these create.
    before = [
      "samba-dc-provision.service"
      "samba-dc.service"
    ];
    path = [
      pkgs.coreutils
      pkgs.iproute2
      pkgs.openssl
    ];
    requiredBy = [ "samba-dc.service" ];
    script = ''
      ip link add ipa0 type dummy
      ip addr add 198.51.100.10/32 dev ipa0
      ip link set ipa0 up

      install -d -m 0700 /run/samba-test
      printf '%s' "$(openssl rand -base64 24)" > /run/samba-test/admin-password
      chmod 0600 /run/samba-test/admin-password

      install -d -m 0700 /var/lib/samba/private/tls
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout /var/lib/samba/private/tls/key.pem \
        -out /var/lib/samba/private/tls/cert.pem \
        -days 30 -subj /CN=dc1.ad.example.com \
        -addext subjectAltName=DNS:dc1.ad.example.com,IP:198.51.100.10 2>/dev/null
      cp /var/lib/samba/private/tls/cert.pem /var/lib/samba/private/tls/ca.pem
      chmod 0600 /var/lib/samba/private/tls/key.pem
    '';
    serviceConfig = {
      RemainAfterExit = true;
      Type = "oneshot";
    };
  };
in
checks.nixosTest "reconciler" {
  nodes.dc = {
    environment.systemPackages = [
      reconciler
      readback
    ];
    imports = [ ../modules/server.nix ];
    services.samba-dc.server = {
      adminPasswordFile = "/run/samba-test/admin-password";
      dns.backend = "SAMBA_INTERNAL";
      domain = {
        netbiosName = "EXAMPLE";
        realm = "AD.EXAMPLE.COM";
      };
      enable = true;
      groups = groupOptions;
      hostIp = "198.51.100.10";
      reconcile.enable = false;
      stateDir = "/var/lib/samba";
      tls.acme.enable = false;
      users = userOptions;
    };
    systemd.services.samba-test-fixtures = fixtures;
    virtualisation = {
      cores = 2;
      diskSize = 4096;
      memorySize = 3072;
    };
  };

  testScript = ''
    import json
    import shlex

    SMB_CONF = "/etc/samba/smb.conf"
    BASE = "DC=ad,DC=example,DC=com"
    SECRET_FILE = "/run/samba-test/admin-password"
    DIRECTORY = "${directoryJson}"
    MAIL_CHANGED = "${mailChangedJson}"
    EXPECTED = json.load(open("${expectedJson}"))
    READBACK = "samba-test-python ${readbackPy}"

    RECORD_KEYS = {"action", "applied", "attribute", "dn", "kind", "name", "new", "old"}
    FIRST_RUN = [
        ("create", "group", "admins", None),
        ("create", "group", "staff", None),
        ("create", "user", "alice", None),
        ("create", "user", "bob", None),
        ("create", "user", "carol", None),
        ("add", "group", "admins", "member"),
        ("set", "group", "admins", "memberUid"),
        ("add", "group", "staff", "member"),
        ("set", "group", "staff", "memberUid"),
    ]


    def reconcile(config, out, extra=""):
        return dc.execute(
            f"samba-dc-reconcile --config {config} --smb-conf {SMB_CONF} {extra}"
            f" > /run/samba-test/{out}.jsonl 2> /run/samba-test/{out}.err"
        )[0]


    def records(out):
        text = dc.succeed(f"cat /run/samba-test/{out}.jsonl")
        return [json.loads(line) for line in text.splitlines() if line.strip()]


    def readback():
        return json.loads(dc.succeed(f"{READBACK} {SMB_CONF} {BASE}"))


    dc.start()
    dc.wait_for_unit("multi-user.target")
    dc.wait_for_unit("samba-dc.service")
    dc.wait_until_succeeds("test -S /var/lib/samba/private/ldap_priv/ldapi", timeout=900)
    # The socket file can exist before the LDAP server answers on it. The configure step
    # connects with retries, so waiting for it means the first reconcile run can connect.
    dc.wait_for_unit("samba-dc-configure.service")
    secret = dc.succeed(f"cat {SECRET_FILE}").strip()

    # 1. The first run applies what the declaration needs, and reports each change.
    status = reconcile(DIRECTORY, "run1")
    assert status == 0, dc.succeed("cat /run/samba-test/run1.err")
    first = records("run1")
    assert all(r["applied"] is True for r in first), first
    assert all(set(r) == RECORD_KEYS for r in first), first
    assert len([r for r in first if r["kind"] == "ou"]) <= 1, first
    shape = [
        (r["action"], r["kind"], r["name"], r["attribute"])
        for r in first
        if r["kind"] != "ou"
    ]
    assert shape == FIRST_RUN, shape

    # 2. A second run finds nothing to do.
    status = reconcile(DIRECTORY, "run2")
    assert status == 0, dc.succeed("cat /run/samba-test/run2.err")
    assert records("run2") == [], records("run2")

    # 3. The POSIX attributes, the flags and the memberships are as declared.
    state = readback()
    for name, want in EXPECTED["users"].items():
        got = state["users"][name]
        for attr, values in want.items():
            assert got[attr] == values, (name, attr, got[attr], values)
        uac = int(got["userAccountControl"][0])
        assert bool(uac & 2) == (name in EXPECTED["disabled"]), (name, uac)
    for name, want in EXPECTED["groups"].items():
        got = state["groups"][name]
        for attr, values in want.items():
            assert got[attr] == values, (name, attr, got[attr], values)
        assert len(got["member"]) == len(want["memberUid"]), (name, got["member"])
        for login in want["memberUid"]:
            assert any(dn.lower().startswith(f"cn={login},") for dn in got["member"]), (
                name,
                login,
                got["member"],
            )

    # 4. A dry run with bob's mail changed reports that one change, exits 2, and writes nothing.
    status = reconcile(MAIL_CHANGED, "run3", "--dry-run")
    assert status == 2, dc.succeed("cat /run/samba-test/run3.err")
    pending = [
        (r["action"], r["kind"], r["name"], r["attribute"], r["applied"], r["new"])
        for r in records("run3")
    ]
    assert pending == [("set", "user", "bob", "mail", False, "bob@example.org")], pending
    assert readback()["users"]["bob"]["mail"] == ["bob@example.com"]

    # 5. The admin password reaches no output, error text, journal or config file.
    dc.succeed(f"test -f {SMB_CONF}")
    quoted = shlex.quote(secret)
    for path in [
        "/run/samba-test/run1.jsonl",
        "/run/samba-test/run1.err",
        "/run/samba-test/run2.err",
        "/run/samba-test/run3.jsonl",
        "/run/samba-test/run3.err",
        SMB_CONF,
    ]:
        status, _ = dc.execute(f"grep -qF -- {quoted} {path}")
        assert status != 0, f"the admin password appears in {path}"
    status, _ = dc.execute(f"journalctl --no-pager | grep -qF -- {quoted}")
    assert status != 0, "the admin password appears in the journal"
    for out in ["run1", "run2", "run3"]:
        assert "password" not in dc.succeed(f"cat /run/samba-test/{out}.jsonl").lower()
  '';
}
