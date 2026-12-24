---
title: Repository layout
description: Where each part of samba-nix lives, what the flake exports, and what CI checks.
order: 6
tags: [reference, contributing]
updated: 2026-12-16
---

## Layout

| Path | What it holds |
| --- | --- |
| `flake.nix` | The inputs and every output. |
| `lib/samba.nix` | The Samba 4.25.3 DC build, with its version and source hash pinned here rather than in the lock. |
| `lib/reconciler.nix` | `samba-dc-reconcile`, wrapped with Samba's Python bindings. |
| `modules/server.nix` | `nixosModules.server`: the DC, provisioning, configuration, TLS and the reconciler unit. |
| `modules/authentik.nix` | `nixosModules.authentik`: the blueprint and credentials that wire authentik-nix to the DC on the same host. |
| `modules/client.nix` | `nixosModules.client`: krb5.conf with PKINIT from a smart card, pcscd, browser Negotiate policies, and the domain join (`samba-dc-join`, SSSD, PAM). |
| `lib/pkinit-check.sh` | `samba-dc-pkinit-check`, run before the DC starts with PKINIT on. |
| `modules/devenv.nix` | This repository's development shell. |
| `py/samba_dc/` | The reconciler: a pure planner and config parser, and the only module that imports Samba (`directory.py`). See its [README](../py/samba_dc/README.md). |
| `tests/` | One flake check per `.nix` file, the Python unit tests, and `fixtures/`. |
| `.github/` | CI, Dependabot, releases and the repository settings as data (`repo-policy/`). |

## Flake outputs

| Output | What it is |
| --- | --- |
| `nixosModules.server`, `.client`, `.default` | The modules; `default` imports server and client. |
| `nixosModules.authentik` | The authentik wiring. Import it with authentik-nix's module; it is not in `default`. |
| `flakeModules.default` | A flake-parts module that re-exports the NixOS modules. |
| `packages.<system>.samba`, `.reconciler` | The Samba build and the reconciler (Linux only). |
| `lib.samba`, `lib.reconciler` | The same, as functions of `pkgs`. |
| `devShells.<system>.default` | The development shell. |

## Working on it

```sh
direnv allow              # or: nix develop --no-pure-eval
nix fmt                   # format the Nix files
nix flake check           # the flake checks CI runs, VM tests included
prek run --all-files      # the hooks CI's lint job runs
```

The shell puts `samba-tool`, `samba-dc-reconcile` and the lint tools on `PATH`, with Samba's Python bindings on `PYTHONPATH`. It runs no services: the DC is exercised by the VM tests.

Commits follow [Conventional Commits](https://www.conventionalcommits.org/), as `committed.toml` defines them. Releases are cut by release-please, which fast-forwards the `release` branch to each tag.

## What CI checks

`nix flake check` covers:

- the Nix lint (nixfmt-rs, statix, deadnix), the shared config and nix-devops's convention checks (CI pins, Dependabot, check names), and that attribute sets are in alphabetical order;
- the workflow lint (actionlint and zizmor) and a gitleaks scan of the tree;
- `ty` and the reconciler's unit tests;
- on Linux, `samba-build` (the built Samba's binaries, services and Python bindings, without a VM), `no-secrets` (no password reaches a file the module renders), the PKINIT and authentik evaluation checks, and the NixOS VM tests against a live DC: `server-vm`, `server-reboot` (setup on the state of an earlier start), `reconciler`, `server-pkinit`, `server-authentik` (with authentik from authentik-nix, served by the nix-community cache), `client-smartcard`, `client-join` and `client-ssh`.

Pull requests need `lint`, `flake` and `pr-policy` to pass. Dependabot bumps `flake.lock` and the hooks weekly, and those pull requests merge on green; GitHub Actions bumps wait for a person.
