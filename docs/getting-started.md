---
title: Getting started
description: Add samba-nix to a NixOS host, give it an address, secrets and a certificate, and bring up a domain controller.
order: 1
tags: [quick-start, nixos, tls, secrets]
updated: 2026-12-21
---

This page takes a NixOS host to a running domain controller. It assumes a Linux host with flakes enabled. The examples use the realm `AD.EXAMPLE.COM`, the NetBIOS name `EXAMPLE` and the DC name `dc1.ad.example.com`: replace them with your own.

> [!WARNING]
> The realm and the NetBIOS name are fixed when the domain is first provisioned. Changing either later makes provisioning fail, so choose them before the first start.

## 1. Add the flake

```nix
inputs.samba-nix.url = "github:Avunu/samba-nix/release";
```

The `release` branch moves only when a release is tagged. Follow `github:Avunu/samba-nix` instead for unreleased changes on `main`.

The module builds Samba from the host's own nixpkgs, overridden to Samba 4.25.3 with the DC features. samba-nix's CI builds and tests it against `nixos-unstable`.

## 2. Give the host its address

Samba binds to `hostIp` and nothing else, and the module does not create that address. Put it on an interface first, for example:

```nix
networking.interfaces.eth0.ipv4.addresses = [
  { address = "192.0.2.10"; prefixLength = 24; }
];
```

At the default, `firewall.enable` is off and the module opens no firewall ports. Open TCP 88 (Kerberos) and TCP 636 (LDAPS) to `hostIp` yourself, along with the other ports your clients use: TCP and UDP 53 (DNS), TCP 389 (LDAP), TCP 445 (SMB) and the RPC range, as Samba's [port usage](https://wiki.samba.org/index.php/Samba_AD_DC_Port_Usage) page lists them. UDP 88 is left out on purpose: the module keeps it closed, and the project has not decided to open it. Or set `firewall.enable`: the module then opens TCP 88 and TCP 636 to `hostIp` with an nftables rule, and nothing else. The other ports stay yours to open. The option is host-wide: it also sets `networking.nftables.enable`, so the NixOS nftables service runs for the whole host, not only for that rule. `firewall.enable` needs `networking.firewall.enable`.

## 3. Write the admin password

The domain's `Administrator` password is read from a file when the domain is provisioned, and never from the Nix store or a command line. Use any root-only file outside the store, such as an [agenix](https://github.com/ryantm/agenix) or sops-nix secret. The module refuses a path under `/nix/store`.

## 4. Provide a certificate

The DC will not start without `cert.pem` (the full chain), `key.pem` (mode `0600`, owned by root) and `ca.pem` in `<stateDir>/private/tls/`, and it checks that the key matches the certificate. Choose one:

- **Let's Encrypt over Cloudflare DNS-01.** samba-nix requests the certificate before the DC's first start, and on renewal copies the files in and reloads them into the running DC without a restart. The name is published in Certificate Transparency logs.

  ```nix
  services.samba-dc.server.tls.acme = {
    enable = true;
    acceptTerms = true; # the Let's Encrypt subscriber agreement
    domain = "dc1.ad.example.com";
    credentialFiles = {
      CF_DNS_API_TOKEN_FILE = config.age.secrets.cloudflare-dns-token.path;
      CF_ZONE_API_TOKEN_FILE = config.age.secrets.cloudflare-zone-token.path;
    };
  };
  ```

- **Your own files.** Leave `tls.acme.enable` off and put the three files in `<stateDir>/private/tls/` (by default `/var/lib/samba/private/tls/`) yourself, before the DC starts.

## 5. Declare the domain

```nix
{ config, inputs, ... }:
{
  imports = [ inputs.samba-nix.nixosModules.server ];

  services.samba-dc.server = {
    enable = true;
    domain = {
      realm = "AD.EXAMPLE.COM";
      netbiosName = "EXAMPLE";
    };
    hostIp = "192.0.2.10";
    adminPasswordFile = config.age.secrets.samba-admin.path;

    groups.staff.gidNumber = 10000;
    users.alice = {
      mail = "alice@example.com";
      uidNumber = 10001;
      gidNumber = 10000;
      groups = [ "staff" ];
    };
  };
}
```

The DC is named `dc1` by default (`hostName`), so its DNS name is `dc1.ad.example.com`. Users are created in `OU=Staff,DC=ad,DC=example,DC=com` by default (`domain.usersOu`). See [Users and groups](users-and-groups.md) for the account options, and [Options](options.md) for the rest.

## 6. Rebuild and check

```sh
sudo nixos-rebuild switch
systemctl status samba-dc samba-dc-configure samba-dc-reconcile
journalctl -u samba-dc-provision -u samba-dc-reconcile
```

The reconciler logs one JSON line per change it made. Then, from the DC:

```sh
sudo samba-tool domain info 192.0.2.10
sudo samba-tool user list
```

New users have a random password that nobody knows. Give alice a first password as [Users and groups](users-and-groups.md#first-passwords) describes.

## 7. Sign in with smart cards (optional)

With `pkinit.enable`, users sign in with a smart-card certificate and have no password. Every declared user then needs a `certificateFile`, and the DC needs its own KDC certificate and three files, none of them from the Nix store:

```nix
services.samba-dc.server = {
  pkinit = {
    enable = true;
    caFile = config.age.secrets.pkinit-ca.path;
    kdcCertificate = config.age.secrets.pkinit-kdc-cert.path;
    kdcKey = config.age.secrets.pkinit-kdc-key.path;
    revocationList = config.age.secrets.pkinit-crl.path; # optional
  };
  users.alice.certificateFile = config.age.secrets.alice-cert.path;
};
```

- Each user's certificate needs the UPN `alice@AD.EXAMPLE.COM`, or `alice@example.com` with `domain.upnSuffix = "example.com"` ([Users and groups](users-and-groups.md#signing-in-with-an-email-address)), and its issuer must be in `caFile`.
- The KDC's certificate needs the KPKdc extended key usage and the `id-pkinit-san` name `krbtgt/AD.EXAMPLE.COM@AD.EXAMPLE.COM`. Heimdal clients refuse a certificate without either. A Let's Encrypt certificate has neither, so issue a separate one from your CA.
- The DC checks these files before it starts, and refuses to start on a fault. The options are in [Options](options.md#pkinit).
- The module needs `resetRight.scopeDn = null` with PKINIT on, so no bind account can set a password on a smart-card account.
- The `Administrator` keeps its password from `adminPasswordFile`. It is the one account with a password under PKINIT.

Tested: the VM test (`server-pkinit`) signs a user in with a certificate (Heimdal's `kinit`), refuses its Kerberos password after an explicit password is set, refuses a second certificate with the same UPN, refuses a certificate after it is revoked, and stops the DC when the revocation list is empty. Not tested: Windows clients, smart-card hardware and PINs, LDAP and NTLM logon with a certificate, and the CRL publishing process.

Current limits:

- The CA is yours to run. The module reads its files and never issues a certificate. An offline root with a separate issuing CA is a reasonable layout.
- Revocation. Without `revocationList`, a disabled account or a replaced `certificateFile` is the revocation: the reconciler replaces the mapping, and the old certificate no longer matches. With a list, a new list takes effect at the next DC restart (inferred), and a list past its `nextUpdate` only warns.
- Every declared user needs a certificate while PKINIT is on. The module refuses a configuration with a user who has none.
- The reset right is off under PKINIT. Web sign-in goes through authentik over Kerberos or a passkey: see [Smart cards and web sign-in](sign-in.md).
- The module does not enforce which PIV slot holds the key (slot 9a is the usual one) or the card's PIN policy.
- Windows clients are not targeted.
