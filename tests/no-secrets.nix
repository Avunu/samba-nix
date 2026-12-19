# No secret reaches a rendered file. The module is evaluated
# with an admin password file and a bind password file, and both hold one marker string.
# The check fails if that marker appears in any file the module renders: the smb.conf, the
# admin config and the reconciler config. The module names the password files by path and
# never reads them, so the marker must not appear. This is evaluation only: no VM runs.
#
# The evaluation uses nixpkgs' eval-config.nix, not a bare lib.evalModules, because the
# server module declares NixOS options (environment, systemd, security.acme).
{ pkgs, checks }:
let
  inherit (pkgs) lib;
  marker = "marker-7f3a9c1e5b2d4f60a8e1c9d2b4f7a0e3";
  # The files the marker is read from by the check below. The module names the password
  # files by a runtime path, never by a store path, so the configuration names the
  # runtime paths and the store copies stand in for them only in the check.
  adminPassword = pkgs.writeText "admin-password" marker;
  bindPassword = pkgs.writeText "bind-password" marker;
  adminPasswordPath = "/run/secrets/admin-password";
  evaluated =
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      inherit pkgs;
      modules = [
        ../modules/default.nix
        {
          # The minimum a bare system needs to evaluate. Without them nixpkgs asserts about
          # the boot loader and the root filesystem, which are not what this check is about.
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "none";
            fsType = "tmpfs";
          };
          system.stateVersion = "26.11";
        }
        {
          services.samba-dc.server = {
            adminPasswordFile = adminPasswordPath;
            domain = {
              netbiosName = "EXAMPLE";
              realm = "AD.EXAMPLE.COM";
            };
            enable = true;
            groups.admins = {
              gidNumber = 10001;
              members = [ "alice" ];
            };
            hostIp = "198.51.100.10";
            resetRight = {
              bindPasswordFile = toString bindPassword;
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
          };
        }
      ];
      # Null, so the system comes from pkgs and not from builtins.currentSystem, which a
      # pure evaluation does not have.
      system = null;
    }).config;
  # The evaluation must pass every assertion, the ACME ones included. Forcing them here
  # catches a configuration that evaluates but refuses to build, which the rendered files
  # below would not show (for example nixpkgs' acceptTerms assertion for certificates).
  failedMessages = map (a: a.message) (lib.filter (a: !a.assertion) evaluated.assertions);
  rendered = {
    adminConfig = evaluated.environment.etc."samba-nix/admin.json".source;
    reconcileConfig = evaluated.environment.etc."samba-nix/reconcile.json".source;
    smbConf = evaluated.environment.etc."samba/smb.conf".source;
  };
in
assert failedMessages == [ ] || throw (lib.concatStringsSep "; " failedMessages);
checks.script "no-secrets" { } ''
  marker=$(cat ${adminPassword})
  fail=0
  for file in ${rendered.adminConfig} ${rendered.reconcileConfig} ${rendered.smbConf}; do
    if grep -q -F -- "$marker" "$file"; then
      echo "no-secrets: the marker appears in $file" >&2
      fail=1
    fi
  done
  if ! grep -q -F -- "${adminPasswordPath}" ${rendered.adminConfig}; then
    echo "no-secrets: the admin config does not name the password file, so this check looked at the wrong files" >&2
    fail=1
  fi
  if ! grep -q -F -- "alice" ${rendered.reconcileConfig}; then
    echo "no-secrets: the reconciler config does not list alice, so this check looked at the wrong files" >&2
    fail=1
  fi
  if [ "$fail" -ne 0 ]; then exit 1; fi
  touch "$out"
''
