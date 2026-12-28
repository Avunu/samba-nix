# The authentik assertions of modules/server.nix and modules/authentik.nix, evaluated. Each case
# sets one wrong value, and the evaluation must report that assertion's message; the valid case
# must report none. Setting the removed authelia option must fail an assertion. Evaluation only: no VM
# runs. The check is authentik-assertions.
{
  authentik-nix,
  checks,
  pkgs,
}:
let
  inherit (pkgs) lib;

  # A valid server with authentik on, and authentik itself enabled on the same host.
  valid = {
    authentik.enable = true;
    server = {
      adminPasswordFile = "/run/secrets/admin-password";
      authentik = {
        bindPasswordFile = "/run/secrets/authentik-bind";
        enable = true;
        hostName = "auth.example.com";
      };
      domain = {
        netbiosName = "EXAMPLE";
        realm = "AD.EXAMPLE.COM";
      };
      enable = true;
      hostIp = "198.51.100.10";
      users.alice = {
        gidNumber = 10001;
        mail = "alice@example.com";
        uidNumber = 10001;
      };
    };
  };

  # Two OIDC applications: one open with refresh tokens, one for staff only, without them.
  withApps = lib.recursiveUpdate valid {
    samba-dc-authentik.oidcApplications = {
      closed = {
        allowGroups = [ "staff" ];
        offlineAccess = false;
        redirectUris = [ "https://closed.example.com/callback" ];
      };
      open.redirectUris = [ "https://open.example.com/callback" ];
    };
    server.groups.staff = {
      description = "Staff";
      gidNumber = 10100;
    };
  };

  evaluate =
    settings:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      inherit pkgs;
      modules = [
        ../modules/authentik.nix
        ../modules/default.nix
        authentik-nix.nixosModules.default
        {
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "none";
            fsType = "tmpfs";
          };
          system.stateVersion = "26.11";
        }
        {
          services = {
            authentik.enable = settings.authentik.enable;
            samba-dc =
              removeAttrs settings [
                "authentik"
                "samba-dc-authentik"
              ]
              // {
                authentik = settings.samba-dc-authentik or { };
              };
          };
        }
      ];
      system = null;
    }).config;

  failures =
    settings:
    map (assertion: assertion.message) (
      lib.filter (assertion: !assertion.assertion) (evaluate settings).assertions
    );

  cases = {
    "a bind account is a declared user" = {
      expect = "must differ from each other, from resetRight.bindAccount and from every declared user";
      settings = lib.recursiveUpdate valid { server.authentik.bindAccount = "alice"; };
    };
    "an application allows an undeclared group" = {
      expect = "allowGroups must name groups declared in services.samba-dc.server.groups";
      settings = lib.recursiveUpdate withApps {
        samba-dc-authentik.oidcApplications.closed.allowGroups = [ "nobody" ];
      };
    };
    "authentik itself is off" = {
      expect = "needs services.authentik.enable";
      settings = lib.recursiveUpdate valid { authentik.enable = false; };
    };
    "the bind password is in the store" = {
      expect = "bindPasswordFile must not be in the Nix store";
      settings = lib.recursiveUpdate valid {
        server.authentik.bindPasswordFile = "/nix/store/xxxx-bind";
      };
    };
    "the bind password is missing" = {
      expect = "needs authentik.hostName and authentik.bindPasswordFile";
      settings = lib.recursiveUpdate valid { server.authentik.bindPasswordFile = null; };
    };
    "the host name is missing" = {
      expect = "needs authentik.hostName and authentik.bindPasswordFile";
      settings = lib.recursiveUpdate valid { server.authentik.hostName = null; };
    };
    "the ldaps CA is checked against an address" = {
      expect = "needs ldap.uri to name the DC by a DNS name";
      settings = valid // {
        samba-dc-authentik.ldap.caFile = "/etc/ssl/dc-ca.pem";
      };
    };
    "the ldaps CA is in the store" = {
      expect = "ldap.caFile must be a file outside the Nix store";
      settings = valid // {
        samba-dc-authentik.ldap.caFile = "/nix/store/xxxx-ca.pem";
      };
    };
    "the service account is the bind account" = {
      expect = "must differ from each other";
      settings = lib.recursiveUpdate valid { server.authentik.serviceAccount = "svc-authentik"; };
    };
  };

  missing = lib.filter (
    name:
    !lib.any (message: lib.hasInfix cases.${name}.expect message) (failures cases.${name}.settings)
  ) (lib.attrNames cases);
  validFailures = failures valid ++ failures withApps;

  # The valid host: the units get their credentials and wait for the keytab, and the blueprint
  # directory keeps authentik's own blueprints beside this one.
  config = evaluate valid;
  units = config.systemd.services;
  blueprints = config.services.authentik.settings.blueprints_dir;
  appsBlueprint = "${(evaluate withApps).services.authentik.settings.blueprints_dir}/nixos-samba-dc/samba-dc.yaml";
  unitChecks = [
    (lib.elem "samba-dc-http.keytab:/var/lib/samba/private/authentik/http.keytab" units.authentik.serviceConfig.LoadCredential)
    (lib.elem "samba-dc-bind-password:/run/secrets/authentik-bind" units.authentik-worker.serviceConfig.LoadCredential)
    (lib.elem "samba-dc-configure.service" units.authentik.after)
    (lib.elem "samba-dc-configure.service" units.authentik-worker.after)
    (config.services.authentik.settings.web.base_url == "https://auth.example.com")
  ];

  # The authelia stub is removed: setting it fails an assertion that points to authentik.
  removed = lib.any (lib.hasInfix "Use services.samba-dc.server.authentik") (
    failures (lib.recursiveUpdate valid { server.authelia.enable = false; })
  );
in
assert
  validFailures == [ ]
  || throw "a valid authentik server fails: ${lib.concatStringsSep "; " validFailures}";
assert
  missing == [ ]
  || throw "these authentik rules are not enforced: ${lib.concatStringsSep ", " missing}";
assert lib.all lib.id unitChecks || throw "the authentik units are not wired as expected";
assert removed || throw "setting the removed authelia option does not fail evaluation";
checks.script "authentik-assertions" { } ''
  test -f ${blueprints}/nixos-samba-dc/samba-dc.yaml
  test -f ${blueprints}/default/flow-default-authentication-flow.yaml
  # Each application has an access policy bound to it. The open one passes everyone; the closed
  # one checks staff membership. Only the open one offers refresh tokens.
  test "$(grep -c 'model: authentik_policies_expression.expressionpolicy' ${appsBlueprint})" -eq 4
  test "$(grep -c 'target: !KeyOf app-' ${appsBlueprint})" -eq 2
  grep -qF 'for name in ["staff"]:' ${appsBlueprint}
  test "$(grep -c '^      return True$' ${appsBlueprint})" -eq 1
  test "$(grep -c -- '- refresh_token$' ${appsBlueprint})" -eq 1
  test "$(grep -c 'scope-offline_access' ${appsBlueprint})" -eq 1
  touch "$out"
''
