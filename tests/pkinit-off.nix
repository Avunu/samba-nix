# With services.samba-dc.server.pkinit.enable off, the rendered files are the ones HEAD renders:
# smb.conf, the reconciler's and the admin steps' JSON, the samba-dc unit (its Environment and its
# ExecStartPre), and the firewall rule. The fixtures in fixtures/pkinit-off were captured from HEAD
# before the PKINIT options existed. Nix store paths are replaced by HASH before the comparison:
# the samba package and the nixpkgs tools move with the flake lock, and the names that matter (the
# file and unit names, and every setting) stay in the comparison.
# checks.script "pkinit-off" gives the check pkinit-off.
{ pkgs, checks }:
let
  inherit (pkgs) lib;

  evaluated =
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
        {
          networking.firewall.enable = true;
          services.samba-dc.server = {
            adminPasswordFile = "/run/secrets/admin-password";
            domain = {
              netbiosName = "EXAMPLE";
              realm = "AD.EXAMPLE.COM";
            };
            enable = true;
            firewall.enable = true;
            groups.admins = {
              gidNumber = 10001;
              members = [ "alice" ];
            };
            hostIp = "198.51.100.10";
            logLevel = "0 auth_audit:2 kerberos:3";
            resetRight = {
              bindPasswordFile = "/run/secrets/bind-password";
              scopeDn = "OU=Staff,DC=ad,DC=example,DC=com";
            };
            tls.acme = {
              acceptTerms = true;
              credentialFiles = {
                CF_DNS_API_TOKEN_FILE = "/run/secrets/cloudflare-dns-token";
                CF_ZONE_API_TOKEN_FILE = "/run/secrets/cloudflare-zone-token";
              };
              domain = "dc1.ad.example.com";
              enable = true;
            };
            users.alice = {
              gidNumber = 10001;
              groups = [ "admins" ];
              mail = "alice@example.com";
              uidNumber = 10001;
            };
            users.bob = {
              disabled = true;
              gidNumber = 10002;
              mail = "bob@example.com";
              uidNumber = 10002;
            };
          };
        }
      ];
      system = null;
    }).config;

  unit = evaluated.systemd.services.samba-dc;
  unitJson = pkgs.writeText "unit.json" (
    builtins.toJSON {
      inherit (unit)
        after
        requires
        serviceConfig
        wants
        wantedBy
        ;
    }
  );
  firewallJson = pkgs.writeText "firewall.json" (
    builtins.toJSON {
      backend = evaluated.networking.firewall.backend;
      extraInputRules = evaluated.networking.firewall.extraInputRules;
      nftablesEnable = evaluated.networking.nftables.enable;
    }
  );
  # Only the files this module owns: the rest of /etc comes from nixpkgs.
  etcNames = pkgs.writeText "etc-names.txt" (
    lib.concatStringsSep "\n" (
      lib.filter (
        name:
        lib.hasPrefix "samba/" name
        || lib.hasPrefix "samba-nix/" name
        || lib.hasPrefix "nixos-samba-dc/" name
      ) (builtins.attrNames evaluated.environment.etc)
    )
    + "\n"
  );

  rendered = pkgs.runCommand "pkinit-off-rendered" { } ''
    mkdir -p $out
    cp ${evaluated.environment.etc."samba/smb.conf".source} $out/smb.conf
    cp ${evaluated.environment.etc."samba-nix/reconcile.json".source} $out/samba-dc-reconcile.json
    cp ${evaluated.environment.etc."samba-nix/admin.json".source} $out/samba-dc-admin.json
    cp ${unitJson} $out/unit.json
    cp ${firewallJson} $out/firewall.json
    cp ${etcNames} $out/etc-names.txt
    for file in $out/*; do
      sed -E -i 's#/nix/store/[a-z0-9]{32}-#/nix/store/HASH-#g' "$file"
    done
  '';
in
checks.script "pkinit-off"
  {
    tools = [
      pkgs.diffutils
      pkgs.gnused
    ];
  }
  ''
    if ! diff -r ${rendered} ${./fixtures/pkinit-off}; then
      echo "pkinit-off: with pkinit.enable off, the rendered files differ from HEAD's (fixtures/pkinit-off)" >&2
      exit 1
    fi
    touch "$out"
  ''
