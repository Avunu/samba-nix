# The Samba AD domain controller as a NixOS module.
#
# The module names no node. The DC's address is hostIp. The host, or the deployment that
# configures it, owns that address, and Samba is bound to it alone. Every state path is under
# stateDir, so the state moves with its dataset.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.samba-dc.server;

  # The AD base DN from the Kerberos realm: AD.EXAMPLE.COM -> DC=ad,DC=example,DC=com.
  baseDn = lib.concatMapStringsSep "," (part: "DC=${lib.toLower part}") (
    lib.splitString "." cfg.domain.realm
  );
  dnsDomain = lib.toLower cfg.domain.realm;
  netbiosHost = lib.toUpper cfg.hostName;

  tlsDir = "${cfg.stateDir}/private/tls";
  # The HTTP service's keytab for authentik (authentik.keytabFile). Re-exported on every start.
  authentikKeytab = "${cfg.stateDir}/private/authentik/http.keytab";
  ldapiPath = "${cfg.stateDir}/private/ldap_priv/ldapi";

  # A PKINIT file path: absolute, with no comma (the FILE: keystore splits on commas) and no
  # whitespace (so no value can break the krb5.conf line).
  pkinitPath = lib.types.strMatching "/[^,[:space:]]+";
  # Every PKINIT file and user certificate that is set, for the store and tlsDir assertions.
  pkinitPaths = lib.filter (path: path != null) (
    [
      cfg.pkinit.caFile
      cfg.pkinit.kdcCertificate
      cfg.pkinit.kdcKey
      cfg.pkinit.revocationList
    ]
    ++ map (user: user.certificateFile) users
  );
  # The privileged socket. Its path is percent-encoded into the ldapi URL.
  ldapiUrl = "ldapi://" + lib.replaceStrings [ "/" ] [ "%2F" ] ldapiPath;

  # POSIX login names, as the reconciler reads them (py/samba_dc/config.py).
  # At most 20 characters, a letter first, and never a trailing dot (Samba refuses one).
  nameRegex = "[a-z]([a-z0-9._-]{0,18}[a-z0-9_-])?";
  validName = name: builtins.match nameRegex name != null;
  allUnique = values: lib.length values == lib.length (lib.unique values);
  declaredNumbers =
    attribute:
    lib.filter (value: value != null) (map (user: user.${attribute}) (lib.attrValues cfg.users));
  users = lib.attrValues cfg.users;
  groups = lib.attrValues cfg.groups;

  pythonEnv = pkgs.python3.withPackages (ps: [
    ps.cryptography
    ps.dnspython
    ps.markdown
  ]);
  # Samba's Python bindings and tdb's, from the Samba package (lib/samba.nix).
  pythonPath = cfg.package.pythonPath;
  adminEnv = [
    "PYTHONPATH=${pythonPath}"
    "SMB_CONF_PATH=${smbConf}"
  ];

  # Samba's log level string, as debug_parse_levels reads it (lib/util/debug.c): a general level,
  # then class:level pairs. Samba also takes commas, tabs and class:level@file; this takes single
  # spaces only, so that no newline can reach smb.conf.
  logLevelPattern = "[0-9]+( [a-z][a-z0-9_]*:[0-9]+)*";

  # The log level, and the logging backends, at the end of [global]. Samba first keeps the lines the
  # log level allows for each class; syslog then takes those that are at level 9 or below, and
  # systemd-journald keeps them. The file keeps only errors (file@0). Null renders nothing, so
  # smb.conf is unchanged.
  logLines = lib.optionalString (
    cfg.logLevel != null
  ) "\n  log level = ${cfg.logLevel}\n  logging = syslog@9 file@0";

  # The smb.conf the DC runs with. Samba reads the same file for samba-tool, smbcontrol
  # and provisioning (SMB_CONF_PATH). Provisioning writes no smb.conf of its own when this
  # one exists and is not empty.
  smbConf = pkgs.writeText "smb.conf" ''
    [global]
      server role = active directory domain controller
      ad dc functional level = ${cfg.domain.functionLevel}
      realm = ${lib.toUpper cfg.domain.realm}
      workgroup = ${lib.toUpper cfg.domain.netbiosName}
      netbios name = ${netbiosHost}
      interfaces = ${cfg.hostIp}/32
      bind interfaces only = yes
      private dir = ${cfg.stateDir}/private
      state directory = ${cfg.stateDir}
      cache directory = /var/cache/samba
      lock directory = /var/lock/samba
      pid directory = /run/samba
      binddns dir = ${cfg.stateDir}/bind-dns
      ntp signd socket directory = ${cfg.stateDir}/ntp_signd
      tls enabled = yes
      tls keyfile = ${tlsDir}/key.pem
      tls certfile = ${tlsDir}/cert.pem
      tls cafile = ${tlsDir}/ca.pem${logLines}

    [netlogon]
      path = ${cfg.stateDir}/sysvol/${dnsDomain}/scripts
      read only = no

    [sysvol]
      path = ${cfg.stateDir}/sysvol
      read only = no
  '';

  # The declared directory, in the shape the reconciler reads. Groups
  # and users are in name order, because attribute sets iterate in that order. Membership
  # is declared on the group or on the user; the reconciler takes the union.
  # The optional keys are emitted only when set, so with PKINIT off and no UPN suffix the file is
  # unchanged. Each certificate's UPN must be <login>@<upnSuffix>, or <login>@<domain.realm>
  # without a suffix.
  reconcileConfig = pkgs.writeText "samba-dc-reconcile.json" (
    builtins.toJSON (
      {
        inherit baseDn;
        groups = lib.mapAttrsToList (name: group: {
          inherit (group) description gidNumber;
          inherit name;
          members = lib.sort (a: b: a < b) (lib.unique group.members);
        }) cfg.groups;
        schema = 1;
        users = lib.mapAttrsToList (
          name: user:
          {
            inherit (user)
              disabled
              displayName
              gidNumber
              loginShell
              mail
              uidNumber
              unixHome
              ;
            inherit name;
            groups = lib.sort (a: b: a < b) (lib.unique user.groups);
          }
          // lib.optionalAttrs (user.certificateFile != null) {
            inherit (user) certificateFile;
          }
          // lib.optionalAttrs (user.ipPhone != null) { inherit (user) ipPhone; }
          // lib.optionalAttrs (user.telephoneNumber != null) { inherit (user) telephoneNumber; }
        ) cfg.users;
        usersOu = cfg.domain.usersOu;
      }
      // lib.optionalAttrs (cfg.domain.upnSuffix != null) {
        inherit (cfg.domain) upnSuffix;
      }
      // lib.optionalAttrs cfg.pkinit.enable {
        pkinit = {
          realm = lib.toUpper cfg.domain.realm;
        }
        // lib.optionalAttrs (cfg.pkinit.revocationList != null) {
          revocationList = cfg.pkinit.revocationList;
        };
      }
    )
  );

  # What the admin steps need. It names files that hold secrets, and it holds no secret.
  adminConfig = pkgs.writeText "samba-dc-admin.json" (
    builtins.toJSON (
      {
        inherit baseDn ldapiPath smbConf;
        inherit (cfg)
          adminPasswordFile
          hostIp
          hostName
          stateDir
          ;
        baseSchema = cfg.domain.baseSchema;
        bindAccount = cfg.resetRight.bindAccount;
        bindPasswordFile = cfg.resetRight.bindPasswordFile;
        functionLevel = cfg.domain.functionLevel;
        netbiosName = lib.toUpper cfg.domain.netbiosName;
        passwordPolicy = {
          complexity = cfg.passwordPolicy.complexity;
          lockoutDuration = cfg.passwordPolicy.lockoutDuration;
          lockoutThreshold = cfg.passwordPolicy.lockoutThreshold;
          maxAgeDays = cfg.passwordPolicy.maxAgeDays;
          minLength = cfg.passwordPolicy.minLength;
        };
        realm = lib.toUpper cfg.domain.realm;
        resetScopeDn = cfg.resetRight.scopeDn;
        usersOu = cfg.domain.usersOu;
      }
      # Only with joinRight.groups, so the file is unchanged without it.
      // lib.optionalAttrs (cfg.joinRight.groups != [ ]) { joinGroups = cfg.joinRight.groups; }
      # Only with delegation.hosts, likewise.
      // lib.optionalAttrs (cfg.delegation.hosts != [ ]) { delegationHosts = cfg.delegation.hosts; }
      # Only with authentik.enable, so the file is unchanged without it.
      // lib.optionalAttrs cfg.authentik.enable {
        authentik = {
          bindAccount = cfg.authentik.bindAccount;
          bindPasswordFile = cfg.authentik.bindPasswordFile;
          hostName = cfg.authentik.hostName;
          keytabFile = authentikKeytab;
          serviceAccount = cfg.authentik.serviceAccount;
        };
      }
    )
  );

  # Provisioning and configuration, in Python, on Samba's bindings. The script is written
  # to the store as samba-dc-admin.py.
  adminScript = pkgs.writeText "samba-dc-admin.py" ''
    """samba-nix: the DC's admin steps, run by systemd.

        samba-dc-admin.py provision CONFIG   once: create the domain
        samba-dc-admin.py configure CONFIG   on every start: policy, OU, bind account, reset right,
                                             and authentik's accounts and keytab

    CONFIG is the JSON that modules/server.nix renders. It names files that hold secrets, and
    it holds no secret. The admin password is read from its file and given to
    samba.provision.provision(). No password is on a command line or in the log.
    """

    import json
    import logging
    import os
    import re
    import secrets
    import stat
    import subprocess
    import sys
    import time
    import urllib.parse

    import ldb
    from samba.auth import system_session
    from samba.credentials import Credentials
    from samba.dcerpc import security
    from samba.dsdb import (
        DS_DOMAIN_FUNCTION_2012,
        DS_DOMAIN_FUNCTION_2012_R2,
        DS_DOMAIN_FUNCTION_2016,
    )
    from samba.functional_level import string_to_level
    from samba.ndr import ndr_unpack
    from samba.param import LoadParm
    from samba.provision import provision
    from samba.samdb import SamDB

    log = logging.getLogger("samba-nix")

    # User-Force-Change-Password, the reset right, on user objects only.
    RESET_RIGHT = "00299570-246d-11d0-a768-00aa006e0529"
    USER_CLASS = "bf967aba-0de6-11d0-a285-00aa003049e2"
    COMPUTER_CLASS = "bf967a86-0de6-11d0-a285-00aa003049e2"
    # userAccountControl: the password never expires (the service account's keys are in a keytab).
    UF_DONT_EXPIRE_PASSWD = 0x10000
    # userAccountControl: trusted for (unconstrained) delegation. The KDC marks tickets to the
    # account ok-as-delegate, so a client with enforce_ok_as_delegate forwards a TGT to it.
    UF_TRUSTED_FOR_DELEGATION = 0x80000
    # msDS-SupportedEncryptionTypes: AES128 and AES256 only, so the KDC issues no RC4 ticket.
    AES_ONLY = 0x18
    # The ADPREP level for each base schema, as samba-tool passes it. 2008 R2 skips adprep.
    ADPREP = {
        "2008_R2": None,
        "2008_R2_old": None,
        "2012": DS_DOMAIN_FUNCTION_2012,
        "2012_R2": DS_DOMAIN_FUNCTION_2012_R2,
    }
    HISTORY_LENGTH = 24
    WAIT_SECONDS = 180


    def load_config(path):
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)


    def read_secret(path):
        """The first line of a secret file. The value is never logged."""
        with open(path, encoding="utf-8") as handle:
            value = handle.read().rstrip("\r\n")
        if not value:
            raise SystemExit(f"samba-nix: the secret file {path} is empty")
        return value


    def samba_tool(cfg, *args):
        """Run samba-tool against the DC's smb.conf. No argument holds a secret."""
        env = dict(os.environ, SMB_CONF_PATH=cfg["smbConf"])
        proc = subprocess.run(
            ["samba-tool", *args], capture_output=True, text=True, env=env, check=False
        )
        if proc.returncode != 0:
            raise SystemExit(
                f"samba-nix: samba-tool {' '.join(args[:3])} failed: {proc.stderr.strip()}"
            )
        return proc.stdout


    def connect(cfg):
        lp = LoadParm()
        lp.load(cfg["smbConf"])
        creds = Credentials()
        creds.guess(lp)
        url = "ldapi://" + urllib.parse.quote(cfg["ldapiPath"], safe="")
        return SamDB(url=url, session_info=system_session(), credentials=creds, lp=lp)


    def connect_when_ready(cfg):
        """Wait for the privileged socket, then connect. The other ldapi socket appears
        first and gives an anonymous session, so the wait is on this one.

        A socket that exists is not yet a DC that serves: the last start's stays in the
        state directory, and SamDB opens on it without an error. So the connection counts
        once it has answered a search."""
        path = cfg["ldapiPath"]
        last = None
        for _ in range(WAIT_SECONDS):
            if os.path.exists(path) and stat.S_ISSOCK(os.stat(path).st_mode):
                try:
                    db = connect(cfg)
                    db.search(base=cfg["baseDn"], scope=ldb.SCOPE_BASE, attrs=["dn"])
                    return db
                except ldb.LdbError as exc:
                    last = exc
            time.sleep(1)
        raise SystemExit(f"samba-nix: the DC is not serving on {path}: {last}")


    def provision_domain(cfg):
        marker = os.path.join(cfg["stateDir"], "samba-dc-identity.json")
        identity = {"netbiosName": cfg["netbiosName"], "realm": cfg["realm"]}
        if os.path.exists(marker):
            with open(marker, encoding="utf-8") as handle:
                recorded = json.load(handle)
            if recorded != identity:
                log.error(
                    "the domain was provisioned as %s; realm and netbiosName cannot change",
                    recorded,
                )
                return 1
            log.info("the domain is already provisioned as %s", identity)
            return 0
        if os.path.exists(os.path.join(cfg["stateDir"], "private", "sam.ldb")):
            log.error("sam.ldb exists without %s; refusing to provision over it", marker)
            return 1
        base_schema = cfg["baseSchema"]
        result = provision(
            log,
            system_session(),
            smbconf=cfg["smbConf"],
            realm=cfg["realm"],
            domain=cfg["netbiosName"],
            hostname=cfg["hostName"],
            hostip=cfg["hostIp"],
            adminpass=read_secret(cfg["adminPasswordFile"]),
            dns_backend="SAMBA_INTERNAL",
            serverrole="active directory domain controller",
            dom_for_fun_level=string_to_level(cfg["functionLevel"]),
            base_schema=base_schema,
            adprep_level=ADPREP.get(base_schema, DS_DOMAIN_FUNCTION_2016),
            useeadb=False,
            use_rfc2307=False,
            skip_sysvolacl=False,
        )
        result.report_logger(log)
        with open(marker, "w", encoding="utf-8") as handle:
            json.dump(identity, handle)
        log.info("provisioned %s", identity)
        return 0


    def find_account(db, name):
        """The DN and SID of a sAMAccountName under the base DN, or (None, None)."""
        res = db.search(
            base=db.get_default_basedn(),
            scope=ldb.SCOPE_SUBTREE,
            expression=f"(sAMAccountName={name})",
            attrs=["objectSid"],
        )
        if len(res) == 0:
            return None, None
        return str(res[0].dn), str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0]))


    def apply_policy(cfg):
        policy = cfg["passwordPolicy"]
        samba_tool(
            cfg,
            "domain",
            "passwordsettings",
            "set",
            f"--min-pwd-length={policy['minLength']}",
            "--complexity=" + ("on" if policy["complexity"] else "off"),
            f"--account-lockout-threshold={policy['lockoutThreshold']}",
            f"--account-lockout-duration={policy['lockoutDuration']}",
            f"--max-pwd-age={policy['maxAgeDays']}",
            "--min-pwd-age=0",
            f"--history-length={HISTORY_LENGTH}",
        )
        log.info("password policy applied: %s", policy)


    def ensure_ou(db, ou_dn, base_dn):
        """Create each missing OU of ou_dn, outermost first."""
        rdns = ou_dn[: -len(base_dn)].rstrip(",").split(",")
        parent = base_dn
        for rdn in reversed(rdns):
            dn = f"{rdn},{parent}"
            try:
                db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["dn"])
            except ldb.LdbError:
                db.create_ou(dn)
                log.info("created %s", dn)
            parent = dn


    def ensure_bind_account(db, name, password_file):
        """A bind account is created once, with the password from its file.
        Its password is not changed afterwards: rotate it by hand."""
        dn, _ = find_account(db, name)
        if dn is None:
            db.newuser(name, read_secret(password_file))
            log.info("created the bind account %s", name)


    def ensure_service_principal(db, name, spn):
        """The account that holds authentik's HTTP principal. It is created once, with a random
        password that nobody keeps: its keys reach authentik only in the keytab. Its SPN, its
        encryption types and its never-expiring password are set on every start."""
        base = db.get_default_basedn()
        holders = db.search(
            base=base,
            scope=ldb.SCOPE_SUBTREE,
            expression=f"(servicePrincipalName={ldb.binary_encode(spn)})",
            attrs=["sAMAccountName"],
        )
        others = [
            str(msg["sAMAccountName"][0])
            for msg in holders
            if str(msg["sAMAccountName"][0]).lower() != name.lower()
        ]
        if others:
            raise SystemExit(
                f"samba-nix: the SPN {spn} is already held by {', '.join(others)}, not {name}"
            )
        dn, _ = find_account(db, name)
        if dn is None:
            # The prefix meets the complexity rule whatever the random part holds.
            db.newuser(name, "Aa1-" + secrets.token_urlsafe(32))
            log.info("created the service account %s", name)
            dn, _ = find_account(db, name)
        res = db.search(
            base=dn,
            scope=ldb.SCOPE_BASE,
            attrs=["servicePrincipalName", "msDS-SupportedEncryptionTypes", "userAccountControl"],
        )[0]
        current_spns = sorted(str(value) for value in res.get("servicePrincipalName", []))
        enctypes = int(str(res["msDS-SupportedEncryptionTypes"][0])) if "msDS-SupportedEncryptionTypes" in res else None
        uac = int(str(res["userAccountControl"][0]))
        msg = ldb.Message()
        msg.dn = ldb.Dn(db, dn)
        if current_spns != [spn]:
            msg["servicePrincipalName"] = ldb.MessageElement(
                [spn], ldb.FLAG_MOD_REPLACE, "servicePrincipalName"
            )
        if enctypes != AES_ONLY:
            msg["msDS-SupportedEncryptionTypes"] = ldb.MessageElement(
                [str(AES_ONLY)], ldb.FLAG_MOD_REPLACE, "msDS-SupportedEncryptionTypes"
            )
        if not uac & UF_DONT_EXPIRE_PASSWD:
            msg["userAccountControl"] = ldb.MessageElement(
                [str(uac | UF_DONT_EXPIRE_PASSWD)], ldb.FLAG_MOD_REPLACE, "userAccountControl"
            )
        if len(msg) > 0:
            db.modify(msg)
            log.info("set the SPN %s on %s, with AES only", spn, name)


    def export_keytab(cfg, spn, path):
        """Export the principal's keys to a fresh keytab, then move it into place. exportkeytab
        appends to an existing file, so it writes a new one each time. Mode 0600, root."""
        directory = os.path.dirname(path)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        fresh = path + ".new"
        if os.path.exists(fresh):
            os.unlink(fresh)
        old = os.umask(0o077)
        try:
            samba_tool(cfg, "domain", "exportkeytab", fresh, f"--principal={spn}")
        finally:
            os.umask(old)
        os.chmod(fresh, 0o600)
        os.replace(fresh, path)
        log.info("exported the keytab for %s to %s", spn, path)


    def ensure_authentik(cfg, db):
        authentik = cfg["authentik"]
        ensure_bind_account(db, authentik["bindAccount"], authentik["bindPasswordFile"])
        spn = f"HTTP/{authentik['hostName']}"
        ensure_service_principal(db, authentik["serviceAccount"], spn)
        export_keytab(cfg, spn, authentik["keytabFile"])


    def ensure_reset_right(cfg, db):
        """Grant the bind account the reset right on the scope, unless the ACE is there."""
        scope = cfg["resetScopeDn"]
        dn, sid = find_account(db, cfg["bindAccount"])
        if sid is None:
            raise SystemExit(f"samba-nix: the bind account {cfg['bindAccount']} is missing")
        listing = samba_tool(cfg, "dsacl", "get", f"--objectdn={scope}")
        ace = r"\(OA;[^;)]*;CR;" + RESET_RIGHT + r";[^;)]*;" + re.escape(sid) + r"\)"
        if re.search(ace, listing, re.IGNORECASE):
            log.info("the reset right on %s is already granted to %s", scope, dn)
            return
        samba_tool(
            cfg,
            "dsacl",
            "set",
            f"--objectdn={scope}",
            f"--sddl=(OA;CI;CR;{RESET_RIGHT};{USER_CLASS};{sid})",
        )
        log.info("granted the reset right on %s to %s", scope, dn)


    def ensure_join_right(cfg):
        """Grant each group the right to create computer objects in CN=Computers, so its members
        join a machine with their own credentials. Windows lets any user add ten machines
        (ms-DS-MachineAccountQuota); Samba does not enforce that quota, and grants the right to
        Account Operators only. The creator owns the computer account, which is what a join then
        writes. A grant is added and never taken away: removing a group revokes nothing."""
        db = connect_when_ready(cfg)
        container = f"CN=Computers,{cfg['baseDn']}"
        listing = samba_tool(cfg, "dsacl", "get", f"--objectdn={container}")
        for group in cfg["joinGroups"]:
            dn, sid = find_account(db, group)
            if sid is None:
                raise SystemExit(f"samba-nix: the join group {group} is missing")
            ace = r"\(OA;[^;)]*;[A-Z]*CC[A-Z]*;" + COMPUTER_CLASS + r";[^;)]*;" + re.escape(sid) + r"\)"
            if re.search(ace, listing, re.IGNORECASE):
                log.info("%s may already create computers in %s", dn, container)
                continue
            samba_tool(
                cfg,
                "dsacl",
                "set",
                f"--objectdn={container}",
                f"--sddl=(OA;;CC;{COMPUTER_CLASS};;{sid})",
            )
            log.info("granted %s the right to create computers in %s", dn, container)
        return 0


    def ensure_delegation(cfg):
        """Trust each computer of delegationHosts for delegation, and take the trust away from a
        computer this unit trusted before and that the list no longer names. A computer whose flag
        was set by other means is left alone. The record of what this unit set is a state file.
        A computer joins after the DC starts, so a missing account is skipped, not an error."""
        db = connect_when_ready(cfg)
        record = os.path.join(cfg["stateDir"], "samba-dc-delegation.json")
        try:
            with open(record, encoding="utf-8") as handle:
                recorded = set(json.load(handle))
        except FileNotFoundError:
            recorded = set()
        wanted = {name.upper() for name in cfg["delegationHosts"]}
        ours = set()
        for name in sorted(wanted | recorded):
            dn, _ = find_account(db, name + "$")
            if dn is None:
                log.info("no computer account %s$ yet; join it, then restart this unit", name)
                continue
            res = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["userAccountControl"])[0]
            uac = int(str(res["userAccountControl"][0]))
            on = bool(uac & UF_TRUSTED_FOR_DELEGATION)
            want = name in wanted
            if want == on:
                if want and name in recorded:
                    ours.add(name)
                continue
            if not want and name not in recorded:
                continue
            msg = ldb.Message()
            msg.dn = ldb.Dn(db, dn)
            value = uac | UF_TRUSTED_FOR_DELEGATION if want else uac & ~UF_TRUSTED_FOR_DELEGATION
            msg["userAccountControl"] = ldb.MessageElement(
                [str(value)], ldb.FLAG_MOD_REPLACE, "userAccountControl"
            )
            db.modify(msg)
            if want:
                ours.add(name)
            log.info("%s trust for delegation on %s", "set" if want else "removed", dn)
        with open(record, "w", encoding="utf-8") as handle:
            json.dump(sorted(ours), handle)
        return 0


    def configure(cfg):
        db = connect_when_ready(cfg)
        apply_policy(cfg)
        ensure_ou(db, cfg["usersOu"], cfg["baseDn"])
        if cfg["resetScopeDn"] is not None:
            ensure_bind_account(db, cfg["bindAccount"], cfg["bindPasswordFile"])
            ensure_reset_right(cfg, db)
        if "authentik" in cfg:
            ensure_authentik(cfg, db)
        return 0


    def main(argv):
        commands = ("provision", "configure", "join-right", "delegation")
        if len(argv) != 3 or argv[1] not in commands:
            print(f"usage: samba-dc-admin.py {'|'.join(commands)} CONFIG", file=sys.stderr)
            return 2
        logging.basicConfig(level=logging.INFO, format="samba-nix: %(message)s")
        cfg = load_config(argv[2])
        if argv[1] == "provision":
            return provision_domain(cfg)
        if argv[1] == "join-right":
            return ensure_join_right(cfg)
        if argv[1] == "delegation":
            return ensure_delegation(cfg)
        return configure(cfg)


    if __name__ == "__main__":
        sys.exit(main(sys.argv))
  '';

  # Test of the DC's certificate files before it starts. A bad key at start
  # takes the whole DC down, so the unit refuses to start instead.
  tlsCheck = pkgs.writeShellApplication {
    name = "samba-dc-tls-check";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.openssl
    ];
    text = ''
      dir="$1"
      for file in cert.pem key.pem ca.pem; do
        if [ ! -s "$dir/$file" ]; then
          echo "samba-nix: $dir/$file is missing; the DC needs cert.pem, key.pem and ca.pem" >&2
          exit 1
        fi
      done
      mode=$(stat -c '%a %U' "$dir/key.pem")
      if [ "$mode" != "600 root" ]; then
        echo "samba-nix: $dir/key.pem must be mode 0600 owned by root, found $mode" >&2
        exit 1
      fi
      # A key from one renewal and a certificate from another passes the checks above, and
      # the DC then refuses to start. Compare the public keys; print nothing secret.
      if ! cert_pub=$(openssl x509 -in "$dir/cert.pem" -noout -pubkey </dev/null 2>/dev/null); then
        echo "samba-nix: $dir/cert.pem is not a certificate" >&2
        exit 1
      fi
      if ! key_pub=$(openssl pkey -in "$dir/key.pem" -pubout </dev/null 2>/dev/null); then
        echo "samba-nix: $dir/key.pem is not a private key" >&2
        exit 1
      fi
      if [ "$cert_pub" != "$key_pub" ]; then
        echo "samba-nix: $dir/key.pem does not match $dir/cert.pem" >&2
        exit 1
      fi
    '';
  };

  # The PKINIT files, checked before the DC starts (lib/pkinit-check.sh). A refusal stops the unit,
  # and a warning does not. Used only when pkinit.enable is on.
  pkinitCheck = import ../lib/pkinit-check.nix { inherit pkgs; };
  pkinitCheckCommand = lib.concatStringsSep " " (
    [
      "${pkinitCheck}/bin/samba-dc-pkinit-check"
      cfg.pkinit.kdcCertificate
      cfg.pkinit.kdcKey
      cfg.pkinit.caFile
    ]
    ++ lib.optional (cfg.pkinit.revocationList != null) cfg.pkinit.revocationList
  );

  # The KDC reads its PKINIT settings from [kdc] in the file named by KRB5_CONFIG. Setting KRB5_CONFIG
  # replaces /etc/krb5.conf for the samba process, so this file holds only [kdc]. It holds paths and
  # no key.
  pkinitKrb5Conf = pkgs.writeText "krb5-pkinit.conf" (
    lib.concatStringsSep "\n" (
      [
        "[kdc]"
        "  enable-pkinit = true"
        "  pkinit_identity = FILE:${cfg.pkinit.kdcCertificate},${cfg.pkinit.kdcKey}"
        "  pkinit_anchors = FILE:${cfg.pkinit.caFile}"
      ]
      ++ lib.optional (
        cfg.pkinit.revocationList != null
      ) "  pkinit_revoke = FILE:${cfg.pkinit.revocationList}"
    )
    + "\n"
  );

  # The ACME sync: copy the renewed files into private/tls, then reload the
  # certificate in the running DC. Nothing is restarted. cert.pem carries the full chain
  # (the leaf and the intermediates), and ca.pem is the trust store.
  certDir = config.security.acme.certs.${cfg.tls.acme.domain}.directory or "";
  tlsSync = pkgs.writeShellApplication {
    name = "samba-dc-tls-sync";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      src="${certDir}"
      dst="${tlsDir}"
      install -d -m 0700 -o root -g root "$dst"
      install -m 0600 -o root -g root "$src/key.pem" "$dst/key.pem.new"
      install -m 0644 -o root -g root "$src/fullchain.pem" "$dst/cert.pem.new"
      install -m 0644 -o root -g root "$src/chain.pem" "$dst/ca.pem.new"
      mv -f "$dst/key.pem.new" "$dst/key.pem"
      mv -f "$dst/cert.pem.new" "$dst/cert.pem"
      mv -f "$dst/ca.pem.new" "$dst/ca.pem"
      if ${config.systemd.package}/bin/systemctl is-active --quiet samba-dc.service; then
        SMB_CONF_PATH="${smbConf}" ${cfg.package}/bin/smbcontrol ldap_server reload-certs
      fi
    '';
  };

  # The last start's LDAP sockets, which Samba leaves behind in the state directory. Without
  # them, a socket that exists is this start's.
  removeStaleSockets = pkgs.writeShellScript "samba-dc-remove-stale-sockets" ''
    exec ${pkgs.coreutils}/bin/rm -f ${cfg.stateDir}/private/ldapi ${ldapiPath}
  '';

  dryRunFlag = lib.optionalString cfg.reconcile.dryRun " --dry-run";

  # The reconciler waits for the privileged socket, then runs.
  reconcileRun = pkgs.writeShellApplication {
    name = "samba-dc-reconcile-run";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      for _ in $(seq 1 120); do
        if [ -S "${ldapiPath}" ]; then
          exec ${cfg.reconcile.package}/bin/samba-dc-reconcile --config ${reconcileConfig} --smb-conf ${smbConf} --url ${ldapiUrl}${dryRunFlag}
        fi
        sleep 1
      done
      echo "samba-nix: ${ldapiPath} did not appear; the DC is not serving" >&2
      exit 1
    '';
  };

  # The unit that issues the first certificate and renews it. samba-dc starts after it, so the
  # first start finds the files. (nixpkgs defines no acme-finished-<domain>.target to use.)
  acmeUnits = lib.optional (
    cfg.tls.acme.enable && cfg.tls.acme.domain != null
  ) "acme-${cfg.tls.acme.domain}.service";
in
{
  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion =
          !cfg.authentik.enable || (cfg.authentik.hostName != null && cfg.authentik.bindPasswordFile != null);
        message = "services.samba-dc.server.authentik.enable needs authentik.hostName and authentik.bindPasswordFile";
      }
      {
        assertion = validName cfg.authentik.bindAccount && validName cfg.authentik.serviceAccount;
        message = "services.samba-dc.server.authentik.bindAccount and serviceAccount must be POSIX login names: lower case, a letter first, at most 20 of [a-z0-9._-]";
      }
      {
        # Each account is its own: a shared one would carry the other's password or keys.
        assertion =
          !cfg.authentik.enable
          || allUnique (
            [
              cfg.authentik.bindAccount
              cfg.authentik.serviceAccount
            ]
            ++ lib.optional (cfg.resetRight.scopeDn != null) cfg.resetRight.bindAccount
            ++ lib.attrNames cfg.users
          );
        message = "services.samba-dc.server.authentik.bindAccount and serviceAccount must differ from each other, from resetRight.bindAccount and from every declared user";
      }
      {
        assertion =
          !cfg.authentik.enable
          || cfg.authentik.bindPasswordFile == null
          || !lib.hasPrefix "/nix/store/" cfg.authentik.bindPasswordFile;
        message = "services.samba-dc.server.authentik.bindPasswordFile must not be in the Nix store, which is world-readable";
      }
      {
        assertion = cfg.adminPasswordFile != null;
        message = "services.samba-dc.server.adminPasswordFile must name the file that holds the DC's admin password";
      }
      {
        assertion = cfg.adminPasswordFile == null || !lib.hasPrefix "/nix/store/" cfg.adminPasswordFile;
        message = "services.samba-dc.server.adminPasswordFile must not be in the Nix store, which is world-readable";
      }
      {
        assertion = !cfg.tls.acme.enable || cfg.tls.acme.acceptTerms;
        message = "services.samba-dc.server.tls.acme.acceptTerms must be true to use Let's Encrypt";
      }
      {
        assertion = lib.hasSuffix ",${lib.toLower baseDn}" (lib.toLower cfg.domain.usersOu);
        message = "services.samba-dc.server.domain.usersOu must lie under the base DN ${baseDn}";
      }
      {
        assertion =
          cfg.domain.upnSuffix == null
          ||
            builtins.match "[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+" cfg.domain.upnSuffix
            != null;
        message = "services.samba-dc.server.domain.upnSuffix must be a DNS name of two labels or more, in lower case, such as example.com";
      }
      {
        # Strictly under the base DN: a scope at the base itself would reach every account,
        # admins included, because Samba has no AdminSDHolder.
        assertion =
          cfg.resetRight.scopeDn == null
          || lib.hasSuffix ",${lib.toLower baseDn}" (lib.toLower cfg.resetRight.scopeDn);
        message = "services.samba-dc.server.resetRight.scopeDn must lie under the base DN ${baseDn}, not be it";
      }
      {
        assertion = !cfg.tls.acme.enable || cfg.tls.acme.domain != null;
        message = "services.samba-dc.server.tls.acme.domain must be set when tls.acme.enable is on";
      }
      {
        assertion = cfg.resetRight.scopeDn == null || cfg.resetRight.bindPasswordFile != null;
        message = "services.samba-dc.server.resetRight.bindPasswordFile must be set when resetRight.scopeDn is set";
      }
      {
        assertion = validName cfg.resetRight.bindAccount;
        message = "services.samba-dc.server.resetRight.bindAccount must be a POSIX login name: lower case, a letter first, at most 20 of [a-z0-9._-]";
      }
      {
        assertion = lib.all validName (lib.attrNames cfg.users ++ lib.attrNames cfg.groups);
        message = "users and groups need POSIX login names: lower case, a letter first, at most 20 of [a-z0-9._-]";
      }
      {
        assertion = allUnique (map (user: user.uidNumber) users);
        message = "services.samba-dc.server.users.*.uidNumber must be unique";
      }
      {
        assertion = allUnique (declaredNumbers "ipPhone");
        message = "services.samba-dc.server.users.*.ipPhone must be unique";
      }
      {
        assertion = allUnique (declaredNumbers "telephoneNumber");
        message = "services.samba-dc.server.users.*.telephoneNumber must be unique";
      }
      {
        assertion = allUnique (map (group: group.gidNumber) groups);
        message = "services.samba-dc.server.groups.*.gidNumber must be unique";
      }
      {
        assertion = lib.all (id: id >= 10000) (
          map (user: user.uidNumber) users
          ++ map (user: user.gidNumber) users
          ++ map (group: group.gidNumber) groups
        );
        message = "POSIX ids must be at least 10000";
      }
      {
        assertion = lib.all (member: lib.hasAttr member cfg.users) (
          lib.concatMap (group: group.members) groups
        );
        message = "services.samba-dc.server.groups.*.members must name users declared in users";
      }
      {
        assertion = lib.all (group: lib.hasAttr group cfg.groups) (lib.concatMap (user: user.groups) users);
        message = "services.samba-dc.server.users.*.groups must name groups declared in groups";
      }
      {
        # The rule is in the nixos-fw table, which is not loaded with the firewall off.
        assertion = !cfg.firewall.enable || config.networking.firewall.enable;
        message = "services.samba-dc.server.firewall.enable needs networking.firewall.enable: with the firewall off, no port is filtered";
      }
      {
        # Checks the final values, so that a mkForce that overrides either setting cannot drop the rule.
        assertion =
          !cfg.firewall.enable
          || (config.networking.firewall.backend == "nftables" && config.networking.nftables.enable);
        message = "services.samba-dc.server.firewall.enable needs networking.firewall.backend = \"nftables\" and networking.nftables.enable = true: another setting drops the rule";
      }
      {
        assertion =
          !cfg.pkinit.enable
          || (cfg.pkinit.kdcCertificate != null && cfg.pkinit.kdcKey != null && cfg.pkinit.caFile != null);
        message = "services.samba-dc.server.pkinit.enable needs pkinit.kdcCertificate, pkinit.kdcKey and pkinit.caFile";
      }
      {
        assertion = lib.all (path: !lib.hasPrefix "/nix/store/" path) pkinitPaths;
        message = "services.samba-dc.server.pkinit and users.*.certificateFile must not be in the Nix store, which is world-readable";
      }
      {
        # The ACME sync rewrites key.pem, cert.pem and ca.pem in tlsDir, so no PKINIT file may lie there.
        assertion = lib.all (path: !lib.hasPrefix "${tlsDir}/" path) pkinitPaths;
        message = "services.samba-dc.server.pkinit and users.*.certificateFile must not lie under ${tlsDir}, where the TLS sync rewrites the files";
      }
      {
        # A password set on a smart-card account reopens password logon (the reset right sets passwords).
        assertion = !cfg.pkinit.enable || cfg.resetRight.scopeDn == null;
        message = "services.samba-dc.server.pkinit.enable needs resetRight.scopeDn = null, because a password set on a smart-card account reopens password logon";
      }
      {
        assertion = !cfg.pkinit.enable || lib.all (user: user.certificateFile != null) users;
        message = "services.samba-dc.server.pkinit.enable needs users.*.certificateFile for every user, so that no account is left without a credential";
      }
      {
        assertion = cfg.pkinit.enable || lib.all (user: user.certificateFile == null) users;
        message = "services.samba-dc.server.users.*.certificateFile needs pkinit.enable: with it off, the certificate would be ignored";
      }
    ];

    environment.etc."samba/smb.conf".source = smbConf;
    environment.etc."samba-nix/admin.json".source = adminConfig;
    environment.etc."samba-nix/reconcile.json".source = reconcileConfig;
    # The same two files at the paths this module used before the repository was renamed (it was
    # nixos-samba-dc). No unit reads /etc (they take the store paths), but operators' scripts and
    # runbooks on deployed domain controllers may. Drop these two when nothing does.
    environment.etc."nixos-samba-dc/admin.json".source = adminConfig;
    environment.etc."nixos-samba-dc/reconcile.json".source = reconcileConfig;
    environment.systemPackages = [ cfg.package ];

    # Accepts TCP 88 and 636 addressed to hostIp, and nothing else: no UDP 88, no LDAP, no SMB.
    # nftables loads the rule into the nixos-fw table. networking.nftables.enable loads that table
    # (and makes nftables the backend by default). The backend is pinned at normal priority, so an
    # iptables backend set elsewhere is a conflict. A mkForce on either setting is not a conflict,
    # so the assertions above reject it instead of dropping the rule.
    networking.firewall.backend = lib.mkIf cfg.firewall.enable "nftables";
    networking.firewall.extraInputRules = lib.mkIf cfg.firewall.enable "ip daddr ${cfg.hostIp} tcp dport { 88, 636 } accept";
    networking.nftables.enable = lib.mkIf cfg.firewall.enable true;

    security.acme.acceptTerms = cfg.tls.acme.acceptTerms;
    security.acme.certs = lib.listToAttrs (
      lib.optional cfg.tls.acme.enable {
        name = cfg.tls.acme.domain;
        value = {
          credentialFiles = cfg.tls.acme.credentialFiles;
          dnsProvider = "cloudflare";
          dnsResolver = cfg.tls.acme.dnsResolver;
          # A P-384 leaf key. nixpkgs asks for P-256 unless told otherwise, and Let's Encrypt
          # issues P-384 on request.
          keyType = "ec384";
          postRun = "${tlsSync}/bin/samba-dc-tls-sync";
          profile = cfg.tls.acme.profile;
        }
        // lib.optionalAttrs (cfg.tls.acme.server != null) { server = cfg.tls.acme.server; };
      }
    );

    systemd.services = {
      samba-dc = {
        after = [ "samba-dc-provision.service" ] ++ acmeUnits;
        description = "Samba Active Directory domain controller (samba-nix)";
        requires = [ "samba-dc-provision.service" ];
        serviceConfig = {
          Environment = [
            "SMB_CONF_PATH=${smbConf}"
          ]
          ++ lib.optional cfg.pkinit.enable "KRB5_CONFIG=${pkinitKrb5Conf}";
          ExecStart = "${cfg.package}/sbin/samba --foreground --no-process-group -s ${smbConf}";
          ExecStartPre = [
            "${removeStaleSockets}"
            "${tlsCheck}/bin/samba-dc-tls-check ${tlsDir}"
          ]
          ++ lib.optional cfg.pkinit.enable pkinitCheckCommand;
          LimitNOFILE = 16384;
          Restart = "on-abnormal";
          RestartSec = 5;
          Type = "simple";
        };
        wantedBy = [ "multi-user.target" ];
        wants = acmeUnits;
      };
      samba-dc-configure = {
        after = [ "samba-dc.service" ];
        description = "Apply the samba-nix password policy, OU, bind accounts, reset right and authentik keytab";
        path = [ cfg.package ];
        serviceConfig = {
          Environment = adminEnv;
          ExecStart = "${pythonEnv}/bin/python3 ${adminScript} configure ${adminConfig}";
          RemainAfterExit = true;
          TimeoutStartSec = 900;
          Type = "oneshot";
        };
        wantedBy = [ "multi-user.target" ];
        wants = [ "samba-dc.service" ];
      };
      samba-dc-provision = {
        before = [ "samba-dc.service" ];
        description = "Provision the samba-nix domain, once";
        path = [ cfg.package ];
        serviceConfig = {
          Environment = adminEnv;
          ExecStart = "${pythonEnv}/bin/python3 ${adminScript} provision ${adminConfig}";
          RemainAfterExit = true;
          TimeoutStartSec = 900;
          Type = "oneshot";
        };
        wantedBy = [ "multi-user.target" ];
      };
    }
    // lib.optionalAttrs cfg.reconcile.enable {
      samba-dc-reconcile = {
        after = [ "samba-dc-configure.service" ];
        description = "Make the DC match the declared samba-nix directory";
        requires = [ "samba-dc-configure.service" ];
        serviceConfig = {
          ExecStart = "${reconcileRun}/bin/samba-dc-reconcile-run";
          TimeoutStartSec = 900;
          Type = "oneshot";
        }
        // lib.optionalAttrs cfg.reconcile.dryRun { SuccessExitStatus = "2"; };
        wantedBy = [ "multi-user.target" ];
      };
    }
    // lib.optionalAttrs (cfg.delegation.hosts != [ ]) {
      # A computer joins after the DC starts: restart this unit after a join.
      samba-dc-delegation = {
        after = [ "samba-dc-configure.service" ];
        description = "Trust the delegation.hosts computers for delegation";
        path = [ cfg.package ];
        requires = [ "samba-dc-configure.service" ];
        serviceConfig = {
          Environment = adminEnv;
          ExecStart = "${pythonEnv}/bin/python3 ${adminScript} delegation ${adminConfig}";
          RemainAfterExit = true;
          TimeoutStartSec = 900;
          Type = "oneshot";
        };
        wantedBy = [ "multi-user.target" ];
      };
    }
    // lib.optionalAttrs (cfg.joinRight.groups != [ ]) {
      # After the reconciler, which creates the declared groups a grant may name.
      samba-dc-join-right = {
        after = [
          "samba-dc-configure.service"
        ]
        ++ lib.optional cfg.reconcile.enable "samba-dc-reconcile.service";
        description = "Let the joinRight groups create computer accounts";
        path = [ cfg.package ];
        requires = [ "samba-dc-configure.service" ];
        serviceConfig = {
          Environment = adminEnv;
          ExecStart = "${pythonEnv}/bin/python3 ${adminScript} join-right ${adminConfig}";
          RemainAfterExit = true;
          TimeoutStartSec = 900;
          Type = "oneshot";
        };
        wantedBy = [ "multi-user.target" ];
      };
    };

    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir} 0755 root root -"
      "d ${cfg.stateDir}/private 0700 root root -"
      "d ${tlsDir} 0700 root root -"
      "d ${cfg.stateDir}/ntp_signd 0750 root root -"
      "d /var/cache/samba 0755 root root -"
      "d /var/lock/samba 0755 root root -"
      "d /run/samba 0755 root root -"
      "d /var/log/samba 0755 root root -"
      "d /var/log/samba/cores 0700 root root -"
    ];
  };

  # The authelia stub never worked: authentik (authentik.enable, nixosModules.authentik) replaces it.
  imports = [
    (lib.mkRemovedOptionModule [ "services" "samba-dc" "server" "authelia" "enable" ]
      "Sign-in through Authelia was a stub and is removed. Use services.samba-dc.server.authentik with nixosModules.authentik."
    )
  ];

  options.services.samba-dc.server = {
    adminPasswordFile = lib.mkOption {
      default = null;
      description = "The file that holds the DC's admin password. Read by provisioning only, never on a command line, never in the store.";
      type = lib.types.nullOr lib.types.str;
    };
    authentik = {
      bindAccount = lib.mkOption {
        default = "svc-authentik";
        description = "The account authentik's LDAP source binds as, to sync users and groups. It is created once with the password in bindPasswordFile, and is given no right beyond what every authenticated user has: it reads the directory and writes nothing.";
        type = lib.types.str;
      };
      bindPasswordFile = lib.mkOption {
        default = null;
        description = "A file holding bindAccount's password, outside the Nix store. Read when the account is created, and by authentik (nixosModules.authentik) on each start. Required with authentik.enable.";
        type = lib.types.nullOr lib.types.str;
      };
      enable = lib.mkOption {
        default = false;
        description = "Prepare the DC for authentik: a read-only bind account for its LDAP source, and an account holding the HTTP/<hostName> service principal, whose keys are exported to keytabFile on every start for its Kerberos (SPNEGO) source. nixosModules.authentik wires authentik itself on the same host.";
        type = lib.types.bool;
      };
      hostName = lib.mkOption {
        default = null;
        description = "The name users reach authentik at, such as auth.example.com. Browsers ask the KDC for a ticket to HTTP/<hostName>, so this must be the name in the address bar, not the host's own name.";
        example = "auth.example.com";
        type = lib.types.nullOr (
          lib.types.strMatching "[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"
        );
      };
      keytabFile = lib.mkOption {
        default = authentikKeytab;
        defaultText = lib.literalExpression ''"''${stateDir}/private/authentik/http.keytab"'';
        description = "Where the DC writes the keytab of HTTP/<hostName>: mode 0600, owned by root, rewritten on every start of samba-dc-configure. Read only.";
        readOnly = true;
        type = lib.types.str;
      };
      serviceAccount = lib.mkOption {
        default = "svc-authentik-http";
        description = "The account that holds the HTTP/<hostName> service principal. It has a random password that nobody keeps, AES keys only, and a password that never expires.";
        type = lib.types.str;
      };
    };
    delegation.hosts = lib.mkOption {
      default = [ ];
      description = "Computers trusted for delegation, by name (the computer account without its $): the KDC marks tickets to them ok-as-delegate, so a client with nixosModules.client's ssh.client.delegate forwards its TGT to them, and nowhere else. This is unconstrained delegation: root on such a computer can act as any user who signs in to it with a forwarded TGT, for the ticket's lifetime. A computer that joins later is trusted once samba-dc-delegation runs again. A computer taken off the list loses the trust this unit gave it; emptying the list removes the unit, and leaves the flags: clear them with samba-tool delegation for-any-service <name>$ off.";
      example = [ "desktop" ];
      type = lib.types.listOf (lib.types.strMatching "[A-Za-z0-9-]{1,15}");
    };
    dns = {
      backend = lib.mkOption {
        default = "SAMBA_INTERNAL";
        description = "The DNS backend. Samba's internal DNS server is the only one offered.";
        type = lib.types.enum [ "SAMBA_INTERNAL" ];
      };
    };
    domain = {
      baseSchema = lib.mkOption {
        default = "2019";
        description = "The AD base schema the domain is provisioned with. Fixed at provision.";
        type = lib.types.str;
      };
      functionLevel = lib.mkOption {
        default = "2016";
        description = "The domain functional level. Fixed at provision.";
        type = lib.types.str;
      };
      netbiosName = lib.mkOption {
        description = "The NetBIOS domain name, for example EXAMPLE. Fixed at provision.";
        type = lib.types.str;
      };
      realm = lib.mkOption {
        description = "The Kerberos realm, for example AD.EXAMPLE.COM. Fixed at provision.";
        type = lib.types.str;
      };
      upnSuffix = lib.mkOption {
        default = null;
        description = "An alternative UPN suffix, such as example.com, so users sign in as <login>@<suffix> (their email address, when it matches) while the realm stays domain.realm. The reconciler adds it to the forest's uPNSuffixes and gives every declared user the UPN <login>@<suffix>; under PKINIT, each certificate's UPN must name it. null leaves each user with the UPN Samba gave it, <login>@<the realm in lower case>.";
        example = "example.com";
        type = lib.types.nullOr lib.types.str;
      };
      usersOu = lib.mkOption {
        default = "OU=Staff,${baseDn}";
        defaultText = lib.literalExpression ''"OU=Staff," followed by the base DN of realm'';
        description = "The OU that user accounts are created in. The reset right is scoped to it.";
        type = lib.types.str;
      };
    };
    enable = lib.mkOption {
      default = false;
      description = "Run the samba-nix domain controller on this host.";
      type = lib.types.bool;
    };
    firewall = {
      enable = lib.mkOption {
        default = false;
        description = "Accept inbound TCP 88 (Kerberos) and TCP 636 (LDAPS) addressed to hostIp, as an nftables rule in the nixos-fw table. Nothing else is opened: no UDP 88, no LDAP on 389, no SMB on 445. This is host-wide: it selects the nftables firewall backend and sets networking.nftables.enable, so the NixOS nftables service runs for the whole host, not only for this rule. Needs networking.firewall.enable.";
        type = lib.types.bool;
      };
    };
    groups = lib.mkOption {
      default = { };
      description = "POSIX groups, declared here. Each is created in CN=Users under the base DN.";
      type = lib.types.attrsOf (
        lib.types.submodule (
          { name, ... }:
          {
            options = {
              description = lib.mkOption {
                default = name;
                description = "The group's description. The reconciler requires one.";
                type = lib.types.str;
              };
              gidNumber = lib.mkOption {
                description = "The POSIX group id, from 10000. Unique among groups.";
                type = lib.types.int;
              };
              members = lib.mkOption {
                default = [ ];
                description = "The logins of the members. Users can also name the group (their groups).";
                type = lib.types.listOf lib.types.str;
              };
            };
          }
        )
      );
    };
    hostIp = lib.mkOption {
      description = "The DC's address. Samba binds to it alone. The host, or the deployment that configures it, must already have it.";
      type = lib.types.str;
    };
    hostName = lib.mkOption {
      default = "dc1";
      description = "The DC's host name, so dc1.<realm in lower case> is its DNS name.";
      type = lib.types.str;
    };
    joinRight.groups = lib.mkOption {
      default = [ ];
      description = "Groups whose members may join a machine to the domain with their own credentials (nixosModules.client's samba-dc-join): each may create computer accounts in CN=Computers. Samba does not enforce Windows' ten-machine quota, so a member may add any number. A group taken off the list keeps the right: revoke it with samba-tool dsacl delete. Empty: only administrators join machines.";
      example = [ "Domain Users" ];
      type = lib.types.listOf lib.types.str;
    };
    logLevel = lib.mkOption {
      default = null;
      description = "Samba's log level, as smb.conf's log level takes it: a general level, then class:level pairs, for example \"0 auth_audit:2 kerberos:3\". Null leaves Samba's default. With a level set, the journal under the samba identifier gets each line the level allows, up to level 9, and /var/log/samba/log.samba keeps only errors. A failed sign-in is an auth_audit line at level 2, so the level must include auth_audit:2. The server-log check covers the example level only: it finds no password in the journal or the file at that level.";
      example = "0 auth_audit:2 kerberos:3";
      type = lib.types.nullOr (lib.types.strMatching logLevelPattern);
    };
    package = lib.mkOption {
      default = import ../lib/samba.nix { inherit pkgs; };
      defaultText = lib.literalExpression "import ../lib/samba.nix { inherit pkgs; }";
      description = "The Samba build. Samba 4.25.3 with the DC and LDAP features.";
      type = lib.types.package;
    };
    passwordPolicy = {
      complexity = lib.mkOption {
        default = false;
        description = "Password complexity rules. Off: passphrases are allowed.";
        type = lib.types.bool;
      };
      lockoutDuration = lib.mkOption {
        default = 15;
        description = "Minutes an account stays locked after too many failures.";
        type = lib.types.int;
      };
      lockoutThreshold = lib.mkOption {
        default = 10;
        description = "Failed attempts before an account locks.";
        type = lib.types.int;
      };
      maxAgeDays = lib.mkOption {
        default = 0;
        description = "Days before a password expires. 0 means never.";
        type = lib.types.int;
      };
      minLength = lib.mkOption {
        default = 12;
        description = "The minimum password length. The minimum age is always 0, so a reset can be changed at once.";
        type = lib.types.int;
      };
    };
    pkinit = {
      caFile = lib.mkOption {
        default = null;
        description = "The trust anchors for PKINIT: the PEM CA certificates that sign kdcCertificate and the user certificates. A file outside the Nix store and outside private/tls, where the TLS sync rewrites ca.pem. Read when the DC starts.";
        type = lib.types.nullOr pkinitPath;
      };
      enable = lib.mkOption {
        default = false;
        description = "Log on with smart-card certificates over PKINIT. On: the KDC serves PKINIT with the identity below, and every user the module declares logs on with a certificate only (UF_SMARTCARD_REQUIRED), with no password. Off: nothing about PKINIT is rendered or checked, and the DC is unchanged.";
        type = lib.types.bool;
      };
      kdcCertificate = lib.mkOption {
        default = null;
        description = "The KDC's certificate: a PEM file outside the Nix store, read when the DC starts. The first certificate is the leaf, and intermediates may follow it. The leaf needs the id-pkinit-KPKdc extended key usage (1.3.6.1.5.2.3.5), which Heimdal clients refuse without, and the id-pkinit-san name krbtgt/<realm>@<realm> (Heimdal clients refuse a certificate without it; MIT clients do not check it). The start check checks neither. A Let's Encrypt certificate is expected not to carry it (inferred, not checked against the Let's Encrypt profile), so the KDC needs a separate certificate. The start check refuses a certificate outside its validity period.";
        type = lib.types.nullOr pkinitPath;
      };
      kdcKey = lib.mkOption {
        default = null;
        description = "The private key of kdcCertificate: an unencrypted RSA key of 2048 bits or more, in PEM, mode 0600 and owned by root, outside the Nix store. RSA is the only identity key type this build accepts (inferred from its ECDSA failure; not confirmed on hardware).";
        type = lib.types.nullOr pkinitPath;
      };
      revocationList = lib.mkOption {
        default = null;
        description = "A PEM certificate revocation list, signed by a certificate in caFile, and issued by the CA that issues the user certificates. With a list set, the KDC refuses a certificate whose revocation status it cannot determine, so the list must cover each user certificate's issuer. Null checks no revocation. The KDC reads the list when it starts, so a new list needs a restart (inferred).";
        type = lib.types.nullOr pkinitPath;
      };
    };
    reconcile = {
      dryRun = lib.mkOption {
        default = false;
        description = "Plan only: report the changes that are pending and write nothing. A pending change then exits 2, which counts as success.";
        type = lib.types.bool;
      };
      enable = lib.mkOption {
        default = true;
        description = "Run the reconciler after the DC starts, to make it match users and groups.";
        type = lib.types.bool;
      };
      package = lib.mkOption {
        default = import ../lib/reconciler.nix {
          inherit pkgs;
          samba = cfg.package;
        };
        defaultText = lib.literalExpression "import ../lib/reconciler.nix { inherit pkgs; samba = <package>; }";
        description = "The reconciler, samba-dc-reconcile, built against the Samba package.";
        type = lib.types.package;
      };
    };
    resetRight = {
      bindAccount = lib.mkOption {
        default = "svc-authelia";
        description = "The bind account for sign-in through Authelia. It holds the reset right on scopeDn and nothing else.";
        type = lib.types.str;
      };
      bindPasswordFile = lib.mkOption {
        default = null;
        description = "The file that holds the bind account's password. Read when the account is created, never on a command line.";
        type = lib.types.nullOr lib.types.str;
      };
      scopeDn = lib.mkOption {
        default = null;
        description = "The DN of the OU whose user objects the bind account may reset, for example OU=Staff,DC=ad,DC=example,DC=com. Null grants nothing.";
        type = lib.types.nullOr lib.types.str;
      };
    };
    stateDir = lib.mkOption {
      default = "/var/lib/samba";
      description = "Where the DC keeps its state: the private database, the sysvol and the TLS files. Move it with the dataset.";
      type = lib.types.str;
    };
    tls = {
      acme = {
        acceptTerms = lib.mkOption {
          default = false;
          description = "Accept the Let's Encrypt subscriber agreement, which nixpkgs' ACME module requires before it issues anything. The caller sets it, on purpose.";
          type = lib.types.bool;
        };
        credentialFiles = lib.mkOption {
          default = { };
          description = "The Cloudflare token files for DNS-01, as security.acme.certs expects: CF_DNS_API_TOKEN_FILE and CF_ZONE_API_TOKEN_FILE.";
          type = lib.types.attrsOf lib.types.str;
        };
        dnsResolver = lib.mkOption {
          default = "1.1.1.1:53";
          description = "The resolver lego uses for the DNS-01 zone and propagation checks.";
          type = lib.types.str;
        };
        domain = lib.mkOption {
          default = null;
          description = "The name on the certificate, for example dc1.ad.example.com. Public Certificate Transparency logging applies.";
          type = lib.types.nullOr lib.types.str;
        };
        enable = lib.mkOption {
          default = false;
          description = "Issue and renew the DC's certificate with Let's Encrypt. When off, the files in private/tls are the operator's.";
          type = lib.types.bool;
        };
        profile = lib.mkOption {
          default = "tlsserver";
          description = "The Let's Encrypt profile. tlsserver issues 45-day certificates.";
          type = lib.types.str;
        };
        server = lib.mkOption {
          default = null;
          description = "The ACME directory URL. Null uses nixpkgs' default, production Let's Encrypt.";
          type = lib.types.nullOr lib.types.str;
        };
      };
    };
    users = lib.mkOption {
      default = { };
      description = "Staff accounts, declared here. Each is created in usersOu. Without pkinit.enable, with a generated password that nobody keeps; with it, with a smart-card certificate and no password.";
      type = lib.types.attrsOf (
        lib.types.submodule (
          { name, ... }:
          {
            options = {
              certificateFile = lib.mkOption {
                default = null;
                description = "The user's smart-card certificate: a PEM file outside the Nix store, read by the reconciler on each run. Its UPN must be <login>@<realm>, and it needs the clientAuth and smart-card logon extended key usages and an RSA key of 2048 bits or more. Required when pkinit.enable is on; must be null when it is off.";
                type = lib.types.nullOr pkinitPath;
              };
              disabled = lib.mkOption {
                default = false;
                description = "A disabled account signs in to nothing.";
                type = lib.types.bool;
              };
              displayName = lib.mkOption {
                default = name;
                description = "The display name.";
                type = lib.types.str;
              };
              gidNumber = lib.mkOption {
                description = "The POSIX primary group id, from 10000.";
                type = lib.types.int;
              };
              groups = lib.mkOption {
                default = [ ];
                description = "The groups this user is in, by name.";
                type = lib.types.listOf lib.types.str;
              };
              ipPhone = lib.mkOption {
                default = null;
                description = "The user's extension on the organisation's telephone system, 2 to 10 digits. Unique. Null leaves the attribute as it is in the directory.";
                type = lib.types.nullOr (lib.types.strMatching "[0-9]{2,10}");
              };
              loginShell = lib.mkOption {
                default = "/bin/bash";
                description = "The POSIX login shell.";
                type = lib.types.str;
              };
              mail = lib.mkOption {
                description = "The address used for the first sign-in and for resets. Required.";
                type = lib.types.str;
              };
              telephoneNumber = lib.mkOption {
                default = null;
                description = "The user's public number in E.164, such as +15555550123. Unique. Null leaves the attribute as it is in the directory.";
                type = lib.types.nullOr (lib.types.strMatching "\\+[1-9][0-9]{6,14}");
              };
              uidNumber = lib.mkOption {
                description = "The POSIX user id, from 10000 and unique.";
                type = lib.types.int;
              };
              unixHome = lib.mkOption {
                default = "/home/${name}";
                description = "The POSIX home directory.";
                type = lib.types.str;
              };
            };
          }
        )
      );
    };
  };
}
