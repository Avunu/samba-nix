# samba-nix

A Samba Active Directory domain controller, declared as NixOS modules: the domain, its TLS certificate, its password policy and its staff accounts and groups all live in your NixOS configuration. Built on [nix-devops](https://github.com/Avunu/nix-devops).

**Documentation:** [docs.avunu.net/samba-nix/](https://docs.avunu.net/samba-nix/). The same pages are in [`docs/`](docs/README.md), so they also read on GitHub.

> [!IMPORTANT]
> samba-nix has no release yet. The domain controller (`nixosModules.server`) works and is tested in NixOS VMs. The client module covers Kerberos with a smart card and the browser; it does not join a machine to the domain.

## What it provides

-   **A domain controller**, `nixosModules.server`: Samba 4.25.3 with its internal DNS, provisioned once and bound to one address. Nothing in it names a node, so the state can move with its dataset.
-   **Declared users and groups**: a reconciler that creates and updates POSIX accounts and groups to match the configuration, and never deletes.
-   **TLS**: Let's Encrypt over Cloudflare DNS-01, reloaded into the running DC on renewal, or certificate files you supply. The DC refuses to start on a missing or mismatched key.
-   **Smart-card sign-in (optional)**: PKINIT with declared user certificates, for YubiKeys and other PIV cards. Each user is pinned to one certificate and has no password; the DC checks its PKINIT files before it starts. See [Getting started](docs/getting-started.md#7-sign-in-with-smart-cards-optional).
-   **Web sign-in through authentik (optional)**: `nixosModules.authentik` wires [authentik-nix](https://github.com/nix-community/authentik-nix) on the DC's host to the DC: LDAP sync, Kerberos (SPNEGO) sign-in from a smart-card ticket, and passkeys. See [Smart cards and web sign-in](docs/sign-in.md).
-   **A smart-card client**, `nixosModules.client`: krb5.conf with PKINIT from a PIV card over PC/SC and PKCS#11, browser Negotiate policies, and a domain join with SSSD, so the directory's users sign in with the card.
-   **Policy as code**: the password and lockout policy, the staff OU, and a narrowly scoped password-reset right for a sign-in service, applied on every start.

## Quick start

```nix
# flake inputs
samba-nix.url = "github:Avunu/samba-nix";

# the DC host's configuration; secrets are files outside the Nix store
imports = [ inputs.samba-nix.nixosModules.server ];
services.samba-dc.server = {
  enable = true;
  domain = {
    realm = "AD.EXAMPLE.COM";
    netbiosName = "EXAMPLE";
  };
  hostIp = "192.0.2.10"; # an address the host already has
  adminPasswordFile = config.age.secrets.samba-admin.path;
  users.alice = {
    mail = "alice@example.com";
    uidNumber = 10001;
    gidNumber = 10000;
    groups = [ "staff" ];
  };
  groups.staff.gidNumber = 10000;
};
```

The DC also needs a certificate before it starts. See [Getting started](docs/getting-started.md).

## Where to read more

| I want to… | Read |
| --- | --- |
| set up a domain controller | [Getting started](docs/getting-started.md) |
| add, change or disable accounts | [Users and groups](docs/users-and-groups.md) |
| sign in with YubiKeys, on machines and on the web | [Smart cards and web sign-in](docs/sign-in.md) |
| renew certificates, tune the policy or move the state | [Operations](docs/operations.md) |
| look up an option | [Options](docs/options.md) |
| work on samba-nix itself | [Repository layout](docs/layout.md) |

## Development

```sh
direnv allow              # or: nix develop --no-pure-eval
nix fmt                   # format the Nix files
nix flake check           # the flake checks CI runs, VM tests included
prek run --all-files      # the hooks CI's lint job runs
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org/), as `committed.toml` defines them. See [Repository layout](docs/layout.md) for where things live and what CI runs.

## License

MIT, Copyright (c) 2026 Avunu LLC. See [LICENSE](LICENSE). Samba itself is licensed under the GPL-3.0.
