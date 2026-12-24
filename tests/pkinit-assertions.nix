# The PKINIT assertions of modules/server.nix, evaluated. Each case sets one wrong value, and the
# evaluation must report that assertion's message. The valid case must report no failed assertion.
# This is evaluation only: no VM runs. It uses nixpkgs' eval-config.nix, as no-secrets.nix does,
# because the server module declares NixOS options. The check is pkinit-assertions.
{ pkgs, checks }:
let
  inherit (pkgs) lib;

  # A valid PKINIT-on server. Each case overrides part of it.
  valid = {
    adminPasswordFile = "/run/secrets/admin-password";
    domain = {
      netbiosName = "EXAMPLE";
      realm = "AD.EXAMPLE.COM";
    };
    enable = true;
    hostIp = "198.51.100.10";
    pkinit = {
      caFile = "/run/secrets/root.pem";
      enable = true;
      kdcCertificate = "/run/secrets/kdc.pem";
      kdcKey = "/run/secrets/kdc.key";
    };
    users.alice = {
      certificateFile = "/run/secrets/alice.pem";
      gidNumber = 10001;
      mail = "alice@example.com";
      uidNumber = 10001;
    };
  };

  evaluate =
    server:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      inherit pkgs;
      modules = [
        ../modules/default.nix
        {
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "none";
            fsType = "tmpfs";
          };
          system.stateVersion = "26.11";
        }
        { services.samba-dc.server = server; }
      ];
      system = null;
    }).config;

  # The messages of every assertion that fails for a server configuration.
  failures =
    server:
    map (assertion: assertion.message) (
      lib.filter (assertion: !assertion.assertion) (evaluate server).assertions
    );

  # Each case must fail with a message that names the rule. The text is matched as a substring.
  cases = {
    "a certificate is set with PKINIT off" = {
      expect = "needs pkinit.enable: with it off, the certificate would be ignored";
      server = lib.recursiveUpdate valid { pkinit.enable = false; };
    };
    "a file is under the TLS directory" = {
      expect = "must not lie under /var/lib/samba/private/tls";
      server = lib.recursiveUpdate valid { pkinit.caFile = "/var/lib/samba/private/tls/ca.pem"; };
    };
    "a key is missing" = {
      expect = "needs pkinit.kdcCertificate, pkinit.kdcKey and pkinit.caFile";
      server = lib.recursiveUpdate valid { pkinit.kdcKey = null; };
    };
    "a user certificate is in the store" = {
      expect = "must not be in the Nix store";
      server = lib.recursiveUpdate valid { users.alice.certificateFile = "/nix/store/xxxx-alice.pem"; };
    };
    "a user has no certificate" = {
      expect = "needs users.*.certificateFile for every user";
      server = lib.recursiveUpdate valid {
        users.bob = {
          gidNumber = 10002;
          mail = "bob@example.com";
          uidNumber = 10002;
        };
      };
    };
    "the key is in the store" = {
      expect = "must not be in the Nix store";
      server = lib.recursiveUpdate valid { pkinit.kdcKey = "/nix/store/xxxx-kdc.key"; };
    };
    "the reset right is on" = {
      expect = "needs resetRight.scopeDn = null";
      server = lib.recursiveUpdate valid {
        resetRight = {
          bindPasswordFile = "/run/secrets/bind-password";
          scopeDn = "OU=Staff,DC=ad,DC=example,DC=com";
        };
      };
    };
  };

  # Every case must report its message, and the valid server none.
  missing = lib.filter (
    name: !lib.any (message: lib.hasInfix cases.${name}.expect message) (failures cases.${name}.server)
  ) (lib.attrNames cases);
  validFailures = failures valid;

  # The valid PKINIT-on server: the check runs before the DC, with the revocation list, and the
  # KDC reads its settings from KRB5_CONFIG. The unit is checked here, not by a VM run.
  unit =
    (evaluate (lib.recursiveUpdate valid { pkinit.revocationList = "/run/secrets/crl.pem"; }))
    .systemd.services.samba-dc.serviceConfig;
  unitChecks = [
    (lib.any (line: lib.hasPrefix "KRB5_CONFIG=" line) unit.Environment)
    (lib.isList unit.ExecStartPre)
    (lib.length unit.ExecStartPre == 3)
    (lib.hasInfix "samba-dc-pkinit-check" (lib.last unit.ExecStartPre))
    (lib.hasSuffix "/run/secrets/crl.pem" (lib.last unit.ExecStartPre))
  ];
in
assert
  validFailures == [ ]
  || throw "a valid PKINIT server fails: ${lib.concatStringsSep "; " validFailures}";
assert
  missing == [ ] || throw "these PKINIT rules are not enforced: ${lib.concatStringsSep ", " missing}";
assert lib.all lib.id unitChecks || throw "the PKINIT unit is not rendered as expected";
checks.script "pkinit-assertions" { } ''
  touch "$out"
''
