{
  description = "Samba Active Directory domain controller on NixOS: the Samba build, the NixOS modules and the reconciler";

  inputs = {
    # authentik, its NixOS module and its packages, for nixosModules.authentik's checks. Its
    # nixpkgs is not followed: the project warns that another nixpkgs breaks its Python set, and
    # its own pin is what the nix-community cache holds.
    authentik-nix = {
      inputs.flake-parts.follows = "flake-parts";
      url = "github:nix-community/authentik-nix";
    };
    # The dev shell (modules/devenv.nix), built as frappe-nix builds its own.
    devenv.url = "github:cachix/devenv";
    flake-parts.url = "github:hercules-ci/flake-parts";
    # Shared building blocks and the repository checks (lib.checks). Its own
    # inputs are nixpkgs and flake-parts, both followed, so it adds one node
    # to the lock.
    nix-devops = {
      inputs.flake-parts.follows = "flake-parts";
      inputs.nixpkgs.follows = "nixpkgs";
      url = "github:Avunu/nix-devops/release";
    };
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  # Nix takes a nixConfig only from the flake it is run on, never from an input's, so this names
  # nix-devops's cache too, which this repository builds on. Both are public.
  nixConfig = {
    extra-substituters = [
      "https://cache.avunu.io/samba-nix"
      "https://cache.avunu.io/nix-devops"
      "https://devenv.cachix.org"
      "https://nix-community.cachix.org"
    ];
    extra-trusted-public-keys = [
      "samba-nix-1:YjkBkLKgO+vtUUNbSpvQrshTsV4+TpTC0PuFQX2xgOU="
      "nix-devops-1:yB/UIHsKLQXLTkDUo+pIbsDj1R9gpKsjqVpR7ZHu1gE="
      "devenv.cachix.org-1:w1cLUi8dv3hnoSPGAuibQv+f9TZLr6cv/Hm9XgU50cw="
      "nix-community.cachix.org-1:mB9FSh9qf2dCimDSUo8Zy7bkq5CX+/rkCWyvRCYg3Fs="
    ];
  };

  outputs =
    { self, nixpkgs, ... }@inputs:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));

      base = inputs.nix-devops.lib;

      # Checks named samba-nix-<x>-check (VM tests: vm-test-run-samba-nix-<x>).
      checksFor =
        pkgs:
        base.checks.mk {
          inherit pkgs;
          product = "samba-nix";
        };

      # lib/samba.nix: the Samba 4.25.3 domain controller build.
      samba = pkgs: import ./lib/samba.nix { inherit pkgs; };
      # lib/reconciler.nix: the reconciler, built against the Samba above.
      reconciler =
        pkgs:
        import ./lib/reconciler.nix {
          inherit pkgs;
          samba = samba pkgs;
        };
    in
    {
      checks = forAllSystems (
        pkgs:
        let
          inherit (pkgs) lib;
          checks = checksFor pkgs;
        in
        {
          nix-lint = base.checks.nixLint {
            inherit pkgs;
            # Working notes, which are kept out of the repository and are not Nix.
            ignore = [ ".scratch" ];
            product = "samba-nix";
            src = self;
          };
          option-order = import ./tests/option-order.nix { inherit pkgs checks; };
          # samba-dc-pkinit-check over generated files: one case for each refusal, and the warnings.
          pkinit-check = import ./tests/pkinit-check.nix { inherit pkgs checks; };
          reconciler-unit = import ./tests/reconciler-unit.nix { inherit pkgs checks; };
          shared-config = base.checks.sharedConfig {
            inherit pkgs;
            product = "samba-nix";
            src = self;
          };
          # actionlint (with shellcheck over each run:) and zizmor, offline,
          # with .github/zizmor.yml.
          workflows =
            checks.script "workflows"
              {
                tools = [
                  pkgs.git
                  pkgs.actionlint
                  pkgs.shellcheck
                  pkgs.zizmor
                  pkgs.coreutils
                ];
              }
              ''
                export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
                mkdir repo
                cp -r ${./.github} repo/.github
                chmod -R u+w repo
                cd repo
                git init -q
                actionlint
                zizmor --offline --config .github/zizmor.yml .github/workflows
              '';
        }
        # ci-pins, dependabot and check-names; env-vars does not apply, as
        # samba-nix reads no SAMBA_DC_* variables.
        // removeAttrs (base.checks.conventions {
          checks = self.checks.${pkgs.stdenv.hostPlatform.system};
          # The pre-commit and GitHub Actions pull requests move only what this repository's
          # CI and hooks run, so their commit prefix is chore(deps) (.github/dependabot.yml).
          dependabot.development = [
            { ecosystem = "pre-commit"; }
            { ecosystem = "github-actions"; }
          ];
          inherit pkgs;
          product = "samba-nix";
          src = self;
        }) [ "env-vars" ]
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # The authentik assertions and unit wiring of modules/server.nix and modules/authentik.nix.
          authentik-assertions = import ./tests/authentik-assertions.nix {
            inherit (inputs) authentik-nix;
            inherit pkgs checks;
          };
          # The client module's SSH and PAM wiring, evaluated (tests/client-ssh.nix runs it).
          client-assertions = import ./tests/client-assertions.nix { inherit pkgs checks; };
          # The client module: kinit with a PKCS#11 token (SoftHSM for the card) against a PKINIT DC.
          client-join = import ./tests/client-join.nix { inherit pkgs checks; };
          client-smartcard = import ./tests/client-smartcard.nix { inherit pkgs checks; };
          # SSH between two domain machines with the user's ticket: delegation, access, revocation.
          client-ssh = import ./tests/client-ssh.nix { inherit pkgs checks; };
          # The NixOS evaluation the server module needs: it is Linux only, and a darwin
          # evaluation of the NixOS options fails on packages that do not build there.
          no-secrets = import ./tests/no-secrets.nix { inherit pkgs checks; };
          # The rendered files with pkinit.enable off equal HEAD's (fixtures/pkinit-off), and the
          # PKINIT assertions of the module fire (tests/pkinit-assertions.nix).
          pkinit-assertions = import ./tests/pkinit-assertions.nix { inherit pkgs checks; };
          pkinit-off = import ./tests/pkinit-off.nix { inherit pkgs checks; };
          # The VM test and the Samba interpreter need the Linux-only Samba build.
          reconciler = import ./tests/reconciler.nix { inherit pkgs checks; };
          # The Samba build's binaries, services, flags and Python names, without a VM. A nixpkgs
          # bump that breaks the build fails here first (lock bumps merge only on green).
          samba-build = import ./tests/samba-build.nix { inherit pkgs checks; };
          # gitleaks over the tree, with .gitleaks.toml (its allowlist, and the paths it skips).
          # The prek hook scans only what is staged, so this is what scans the whole tree.
          secret-scan = checks.script "secret-scan" {
            src = self;
            tools = [ pkgs.gitleaks ];
          } "gitleaks dir --no-banner --redact --config .gitleaks.toml .";
          # authentik on the DC's host: the blueprint, the LDAP sync and a SPNEGO sign-in from a
          # smart-card ticket.
          server-authentik = import ./tests/server-authentik.nix {
            inherit (inputs) authentik-nix;
            inherit pkgs checks;
          };
          server-firewall = import ./tests/server-firewall.nix { inherit pkgs checks; };
          server-log = import ./tests/server-log.nix { inherit pkgs checks; };
          # PKINIT with smart-card users: sign-ins, refusals, revocation and the start check.
          server-pkinit = import ./tests/server-pkinit.nix { inherit pkgs checks; };
          # Configure and the reconciler on the state of an earlier start.
          server-reboot = import ./tests/server-reboot.nix { inherit pkgs checks; };
          server-vm = import ./tests/server-vm.nix { inherit pkgs checks; };
          # Samba's Python bindings come from the Samba build, which is Linux only.
          ty = import ./tests/ty.nix { inherit pkgs checks; };
        }
      );

      devShells = forAllSystems (pkgs: {
        default = inputs.devenv.lib.mkShell {
          inherit inputs pkgs;
          modules = [ ./modules/devenv.nix ];
        };
      });

      flakeModules.default = ./modules/flake-module.nix;

      formatter = forAllSystems (
        pkgs:
        pkgs.writeShellScriptBin "samba-dc-fmt" ''
          if [ "$#" -gt 0 ]; then exec ${pkgs.lib.getExe pkgs.nixfmt-rs} "$@"; fi
          exec ${pkgs.findutils}/bin/find . \
            \( -path ./.git -o -path ./.direnv -o -path ./.scratch \) -prune -o \
            -name '*.nix' -type f -exec ${pkgs.lib.getExe pkgs.nixfmt-rs} {} +
        ''
      );

      lib = {
        inherit reconciler samba;
      };

      nixosModules = {
        # authentik wired to the DC on the same host. Import it with authentik-nix's module.
        authentik = ./modules/authentik.nix;
        client = ./modules/client.nix;
        default = ./modules/default.nix;
        server = ./modules/server.nix;
      };

      packages = forAllSystems (
        pkgs:
        # The Samba build and the reconciler are Linux only.
        nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          reconciler = reconciler pkgs;
          samba = samba pkgs;
        }
      );
    };
}
