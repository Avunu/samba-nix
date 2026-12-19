---
title: Smart cards and web sign-in
description: Sign users in with a YubiKey or other PIV card, on their machines over Kerberos and on the web through authentik, with no password.
order: 3
tags: [pkinit, smart-card, yubikey, authentik, kerberos, spnego, passkeys, sssd, domain-join, oidc]
updated: 2026-12-17
---

With smart cards, a user's credential is a certificate on a PIV card such as a YubiKey, unlocked by its PIN. The account has no password. Three pieces carry that credential to everything the user signs in to:

| Piece | Module | What it does |
| --- | --- | --- |
| PKINIT on the DC | `nixosModules.server`, `pkinit` | The KDC issues a Kerberos ticket to whoever proves they hold a declared certificate. |
| The client | `nixosModules.client` | `kinit <login>` reads the card over PC/SC and PKCS#11 and asks for its PIN. Browsers may send the ticket to authentik. With `join`, the machine joins the domain and users sign in to it with the card. |
| authentik | `nixosModules.authentik` with authentik-nix | Web sign-in: the browser's Kerberos ticket (SPNEGO), or a passkey on the same YubiKey for devices that have no ticket. |

```text
card PIN → pcscd (PC/SC) → OpenSC (PKCS#11) → kinit (PKINIT) → Kerberos ticket
                                                        ↓
                                    browser (Negotiate) → authentik → your web apps
phone or other device → passkey (the card's FIDO2 application) → authentik
```

PIV, used for the certificate, and FIDO2, used for the passkey, are separate applications on a YubiKey, with separate credentials. Enrol both.

## 1. PKINIT on the DC

Turn on `pkinit` and give every declared user a `certificateFile`. [Getting started](getting-started.md#7-sign-in-with-smart-cards-optional) covers the CA, the KDC certificate and the checks the DC runs before it starts.

## 2. authentik on the DC's host

authentik runs on the same host as the DC, from [authentik-nix](https://github.com/nix-community/authentik-nix). samba-nix does not run authentik. It prepares the DC and writes a blueprint that authentik applies:

```nix
# flake inputs
authentik-nix.url = "github:nix-community/authentik-nix";

imports = [
  inputs.samba-nix.nixosModules.server
  inputs.samba-nix.nixosModules.authentik
  inputs.authentik-nix.nixosModules.default
];

services.samba-dc.server.authentik = {
  enable = true;
  hostName = "auth.example.com"; # the name in the browser's address bar
  bindPasswordFile = config.age.secrets.authentik-ldap-bind.path;
};

services.authentik = {
  enable = true;
  environmentFile = config.age.secrets.authentik-env.path; # AUTHENTIK_SECRET_KEY=...
  nginx = {
    enable = true;
    enableACME = true;
    host = "auth.example.com";
  };
};
```

On every start, `samba-dc-configure`:

- creates `svc-authentik`, a bind account for authentik's LDAP source. It is created with the password in `bindPasswordFile` and can read the directory and nothing more;
- creates `svc-authentik-http`, which holds the service principal `HTTP/auth.example.com`. It has AES keys only, and a random password that nobody keeps;
- exports that principal's keys to a keytab under `<stateDir>/private/authentik/`, mode 0600, owned by root.

systemd hands the keytab and the bind password to authentik's units through `LoadCredential`. Neither goes into the Nix store.

The blueprint, `samba-nix - Samba AD sign-in`, sets up:

- **An LDAP source** (`samba-dc-ldap`) that syncs the declared users (in `usersOu`, with a `uidNumber`) and groups (with a `gidNumber`) every two hours, and when the source is saved. A disabled account becomes an inactive user. No password is synced, and the Administrator is not synced.
- **A Kerberos source** (`samba-dc-kerberos`) for SPNEGO only. A principal such as `alice@AD.EXAMPLE.COM` signs in as the synced user `alice`. A principal with no such user is refused, because the source has no enrollment flow.
- **A sign-in flow** (`samba-dc-authentication`), made the default brand's flow. It offers the Kerberos button, a passkey (offered by the browser), and a password for local authentik accounts such as `akadmin`. A passkey with user verification is a complete sign-in.
- **A passkey setup flow** (`samba-dc-passkey-setup`): it requires a discoverable credential with user verification. Users find it under MFA devices in their settings.

A user's first sign-in is over Kerberos from a domain machine. They then add a passkey, and use it on devices that have no ticket.

Changes made to these objects in authentik's admin interface are overwritten when the blueprint is next applied. Set `services.samba-dc.authentik.setDefaultFlow = false` to keep your own brand flow.

### The LDAPS connection

authentik's LDAP source connects to `ldaps://<hostIp>`. By default it does not check the DC's certificate. The connection never leaves this host's own address, but it is unauthenticated. To check the certificate, set `services.samba-dc.authentik.ldap.caFile` to the CA that signs it, and `ldap.uri` to a DNS name the certificate carries. The check does not match IP addresses, and the module refuses an address with `caFile` set:

```nix
services.samba-dc.authentik.ldap = {
  uri = "ldaps://dc1.ad.example.com"; # must resolve to hostIp on this host
  caFile = "/etc/ssl/dc-ca.pem";
};
```

### Apps that sign in through authentik

`services.samba-dc.authentik.oidcApplications` declares the apps that sign their users in through authentik over OpenID Connect. Each gets an OAuth2 provider and an application of the same slug, open to every user:

```nix
services.samba-dc.authentik.oidcApplications.grafana = {
  name = "Grafana";
  redirectUris = [ "https://grafana.example.com/login/generic_oauth" ];
  secretFile = config.age.secrets.grafana-oidc.path; # the client secret, which the app has too
};
```

- The client id is the attribute name, and the redirect URIs are compared exactly.
- The provider allows the authorization code grant, with or without PKCE, and refresh tokens. authentik issues a refresh token only when the app asks for the `offline_access` scope.
- The scopes are `openid`, `email`, `profile` and `offline_access`. `profile` carries the user's groups, as `groups`, and its login, as `preferred_username`.
- The issuer is per application: `https://<authentik>/application/o/<id>/`. The other endpoints are shared: `/application/o/authorize/`, `/application/o/token/` and `/application/o/userinfo/`.
- Tokens are signed with authentik's self-signed key (RS256).
- `secretFile` reaches authentik's worker through `LoadCredential`. Leave it `null` for a public client, such as a single-page app or a CLI, which uses PKCE and no secret.

### Rotating the keytab

The keytab is rewritten on every start of `samba-dc-configure`. Its keys change only if `svc-authentik-http`'s password changes, for example after `samba-tool user setpassword svc-authentik-http --random-password`. After that, restart `samba-dc-configure` and then `authentik`.

## 3. The client

On each machine whose users sign in with a card:

```nix
imports = [ inputs.samba-nix.nixosModules.client ];

services.samba-dc.client = {
  enable = true;
  realm = "AD.EXAMPLE.COM";
  kdcs = [ "dc1.ad.example.com" ]; # or [ ] to find them in DNS
  smartCard = {
    enable = true;
    caFile = ./pki/root.pem; # the CA that signs the KDC's certificate; public
  };
  browser.negotiateHosts = [ "auth.example.com" ];
};
programs.firefox.enable = true; # the policy applies where the browser is enabled
```

This writes `/etc/krb5.conf` with the card as the default PKINIT identity. It also runs `pcscd` and installs OpenSC, whose PKCS#11 module reads a YubiKey's PIV application. To use Yubico's own module, set `smartCard.pkcs11Module` to the `libykcs11.so` path from `yubico-piv-tool`. Then:

```sh
kinit alice        # asks for the card's PIN
klist              # krbtgt/AD.EXAMPLE.COM@AD.EXAMPLE.COM
```

Firefox and Chromium then send the ticket to `auth.example.com`, and the Kerberos button signs the user in with no prompt.

### Joining the domain

With `join`, the directory's users sign in to the machine itself. SSSD looks them up (uid, groups, home, shell), and the sign-in prompt asks for the card's PIN:

```nix
services.samba-dc.client.join = {
  enable = true;
  domainController = "dc1.ad.example.com"; # or null to find it in DNS
  allowGroups = [ "staff" ]; # or [ ] for every user of the domain
  pamServices = [ "login" "sddm" ]; # where domain users sign in
};
```

A machine joins once, with a user's own card. On the DC, let a group's members add machines:

```nix
services.samba-dc.server.joinRight.groups = [ "Domain Users" ];
```

Then, on the machine, as root:

```sh
samba-dc-join alice   # asks for alice's PIN, creates the computer account, writes /etc/krb5.keytab
```

alice owns the new computer account. SSSD starts once `/etc/krb5.keytab` exists, and then rotates the machine's password itself.

Windows lets any user add ten machines. Samba does not enforce that quota: without `joinRight`, only administrators can add machines, and with it, a member may add any number. Taking a group off the list does not revoke the right; remove it with `samba-tool dsacl delete`.

How a card sign-in works: `pam_sss` sees the card and asks for its PIN. SSSD checks the certificate against `smartCard.caFile` (or `smartCard.userCaFile`) and finds the user whose `altSecurityIdentities` names it. It then gets a ticket over PKINIT, and the KDC checks the mapping and the CRL again. Without a card, the password prompt follows as before; a card with a wrong PIN ends the attempt. The first sign-in creates the home directory.

The directory's default shell, `/bin/bash`, is not where NixOS keeps bash, so SSSD uses `/run/current-system/sw/bin/bash` for any shell the machine does not list.

### greetd and lock screens

NixOS's greetd service runs `login`'s PAM stack, so the default `pamServices = [ "login" ]` covers it: no entry is needed. SSSD lets a service use the card only if the service is on its list, and greetd is not on SSSD's default list. With `services.greetd.enable`, the module adds it.

A greeter relays PAM's prompts. With a card in the reader, the first prompt is a secret one, "PIN for …", and the greeter answers it with what was typed in its password field, so the PIN goes there. Without a card, the password prompt follows as before. Checked against two greeters' sources:

- `noctalia-greeter` answers the first secret prompt with the typed text, and shows PAM's info messages. It has no field for a user name: it lists users from AccountsService, which knows a domain user once they have signed in on the machine, and from the local user list, where SSSD does not list domain users. Set its `[user].default`, or `--user` on greetd's command line, to show a domain user before their first sign-in.
- The DMS greeter has a user-name field, and answers each prompt with the typed text.

A lock screen that runs `login`'s stack, as Noctalia's does by default, asks for the card in the same way. It runs as the signed-in user, which the `pcscd` polkit rule below lets reach the reader.

A typed password with a card in the reader counts as a wrong PIN. A YubiKey's PIV PIN locks after three wrong tries and needs the PUK to unlock.

## Tested

- `server-authentik` (VM): the DC exports the keytab with AES keys only, and authentik applies the blueprint. The LDAP source syncs a user, a disabled user (inactive) and a group, and not the Administrator. A user with a ticket from its certificate signs in over SPNEGO. With no ticket the answer is 401, and a principal with no authentik user gets no session. A confidential and a public OIDC application become providers. The SPNEGO-signed-in user runs the authorization code flow with PKCE for the confidential one; the token endpoint takes the secret from its file and refuses a wrong one, and userinfo has the user's login, mail and groups.
- `client-smartcard` (VM): with SoftHSM standing in for the card, `kinit testuser` with the PIN alone gives a ticket, and a wrong PIN gives none. `/etc/krb5.conf` and Chromium's policy say what they should.
- `client-join` (VM): the DC grants a declared group the right to add machines. A member joins a machine with the PIN alone. SSSD resolves the user, its group, its home and its shell, and its mapping rule gives the DC's `altSecurityIdentities` value. The user signs in at the console with the card's PIN and gets a home directory and a ticket; a wrong PIN is refused. A scripted greeter speaks greetd's protocol as a graphical one does: greetd relays a secret "PIN" prompt, and the session it starts has a ticket.
- `authentik-assertions` (evaluation): the module's rules and its unit wiring.

## Not tested, and not built

- Not tested: a passkey sign-in, which needs a browser and an authenticator; a physical card and `pcscd`; a real browser's Negotiate; a graphical greeter's or a lock screen's screen. The console and greetd's protocol are tested.
- With polkit on, `pcscd` lets only active sessions reach the reader, and SSSD reads the card before the session exists. The client module adds a polkit rule that lets any local process reach the reader; the card still needs its PIN. It is not tested, because SoftHSM stands in for the card.
- Not built: signing in with the card and no user name (the display manager picks the user from the card), and sign-in while the DC is unreachable (`cache_credentials` is off, so the KDC checks the card at every sign-in).
- authentik's Kerberos source is marked preview upstream. The blueprint is written for the authentik version authentik-nix pins (2026.8 when this was written).
