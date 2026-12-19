# samba-nix's own development shell: flake.nix's devShells.default, built with
# inputs.devenv.lib.mkShell { inherit inputs pkgs; modules = [ ./modules/devenv.nix ]; }.
# It is the shell a contributor enters. The consumer modules are server.nix and
# client.nix, beside this file.
#
# Entered through .envrc, which must read `use flake . --no-pure-eval`, because
# devenv.root below takes PWD. No services run here: the DC is exercised by the VM
# tests under tests/, not by this shell.
{
  inputs,
  lib,
  pkgs,
  ...
}:

let
  system = pkgs.stdenv.hostPlatform.system;
  # The Samba build and the reconciler are Linux only (flake.nix's packages). These are read
  # only when linux is on, so a darwin shell never asks for them.
  linux = pkgs.stdenv.hostPlatform.isLinux;
  samba = inputs.self.packages.${system}.samba;
  reconciler = inputs.self.packages.${system}.reconciler;
  sitePackages = pkgs.python3.sitePackages;
in
{
  # devenv's flake integration has no root of its own. `use flake` evaluates from the
  # checkout, and a pure `nix flake check` has no PWD and only needs the shell to
  # evaluate, not to be entered.
  devenv.root =
    let
      pwd = builtins.getEnv "PWD";
    in
    if pwd != "" then pwd else "/nonexistent/samba-nix";

  enterShell = ''
    # The commit hook for .pre-commit-config.yaml. Idempotent. A failure (say a
    # core.hooksPath of your own) is shown on stderr and does not stop the shell.
    if git rev-parse --git-dir >/dev/null 2>&1; then
      prek install >/dev/null || true
    fi
  '';

  # The Samba Python modules (samba.samdb and friends, from the DC build) and the
  # tdb bindings they import, so scripts run in this shell can import them.
  env.PYTHONPATH = lib.mkIf linux (
    lib.concatStringsSep ":" [
      "${samba}/${sitePackages}"
      "${pkgs.tdb}/${sitePackages}"
    ]
  );

  packages = [
    pkgs.actionlint
    pkgs.deadnix
    pkgs.git
    pkgs.gitleaks
    pkgs.nixfmt-rs
    pkgs.prek
    pkgs.ruff
    pkgs.statix
    pkgs.ty
    pkgs.zizmor
  ]
  # samba-tool (from the DC build) and samba-dc-reconcile.
  ++ lib.optionals linux [
    samba
    reconciler
  ];
}
