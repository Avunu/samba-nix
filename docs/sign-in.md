---
title: Smart cards and web sign-in
description: Sign users in with a YubiKey or other PIV card, on their machines over Kerberos and on the web through authentik, with no password.
order: 3
tags: [pkinit, smart-card, yubikey, authentik, kerberos, spnego, passkeys, sssd, domain-join, oidc, ssh, delegation]
updated: 2026-12-21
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

### The base URL

authentik 2026.11 and later do not start without a base URL, the address users reach authentik at. The module sets `services.authentik.settings.web.base_url` to `https://<hostName>`. If authentik is served at another address, such as on another port, set it:

```nix
services.authentik.settings.web.base_url = "https://auth.example.com:8443";
```

authentik takes this value only while its own Base URL is empty. After that, change it under System > Settings in the admin interface. When upgrading from 2026.8, check it there.

### The LDAPS connection

authentik's LDAP source connects to `ldaps://<hostIp>`. By default it does not check the DC's certificate. The connection never leaves this host's own address, but it is unauthenticated. To check the certificate, set `services.samba-dc.authentik.ldap.caFile` to the CA that signs it, and `ldap.uri` to a DNS name the certificate carries. The check does not match IP addresses, and the module refuses an address with `caFile` set:

```nix
services.samba-dc.authentik.ldap = {
  uri = "ldaps://dc1.ad.example.com"; # must resolve to hostIp on this host
  caFile = "/etc/ssl/dc-ca.pem";
};
```

### Apps that sign in through authentik

`services.samba-dc.authentik.oidcApplications` declares the apps that sign their users in through authentik over OpenID Connect. Each gets an OAuth2 provider and an application of the same slug, open to every user unless `allowGroups` names groups:

```nix
services.samba-dc.authentik.oidcApplications.grafana = {
  name = "Grafana";
  redirectUris = [ "https://grafana.example.com/login/generic_oauth" ];
  secretFile = config.age.secrets.grafana-oidc.path; # the client secret, which the app has too
  allowGroups = [ "staff" ]; # or [ ] for every user
};
```

This is the bridge from a machine's Kerberos ticket to the apps: the browser sends the ticket to authentik (SPNEGO), authentik opens its own session, and each app the user may use signs them in from that session over OpenID Connect, with no prompt. The app never sees the ticket.

- The client id is the attribute name, and the redirect URIs are compared exactly.
- `allowGroups` lists groups from `services.samba-dc.server.groups`, which the LDAP source syncs. A user in none of them is refused at authorization and gets no code. The check is an expression policy on group names, bound to the application, so it holds before the first sync; with `allowGroups` empty the policy passes everyone, so emptying the list opens the app again.
- The provider allows the authorization code grant, with or without PKCE, and refresh tokens. authentik issues a refresh token only when the app asks for the `offline_access` scope. `offlineAccess = false` takes both away: the app signs the user in again when its access token expires.
- The scopes are `openid`, `email`, `profile` and, unless `offlineAccess` is off, `offline_access`. `profile` carries the user's groups, as `groups`, and its login, as `preferred_username`. `email` carries the address and `email_verified`, true for a user synced from the directory, whose address only the declaration changes, and false for any other.
- The issuer is per application: `https://<authentik>/application/o/<id>/`. The other endpoints are shared: `/application/o/authorize/`, `/application/o/token/` and `/application/o/userinfo/`.
- Tokens are signed with authentik's self-signed key (RS256).
- `secretFile` reaches authentik's worker through `LoadCredential`. Leave it `null` for a public client, such as a single-page app or a CLI, which uses PKCE and no secret.

Each session lasts on its own terms. The Kerberos ticket's expiry does not end authentik's session, and a refresh token keeps an app's session going past both. Disabling a user on the DC reaches authentik at the LDAP source's next sync (every two hours, or when the source is saved): the user becomes inactive, and authentik then refuses its refresh tokens.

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

### SSH between domain machines

With `ssh`, a user who holds a ticket signs in to another domain machine with no key, no password and no PIN. The card is read once, by `kinit`, on the machine in front of the user; the other machine checks the ticket with the keytab its join wrote.

```nix
# On the machines users sign in to:
services.samba-dc.client = {
  join = {
    enable = true;
    allowGroups = [ "staff" ];
    extraHostNames = [ "desktop.tailnet-name.ts.net" ]; # other names it is reached by
  };
  ssh.server.enable = true;
};

# On the machines users sign in from:
services.samba-dc.client.ssh.client = {
  enable = true;
  hostPatterns = [ "*.ad.example.com" "*.tailnet-name.ts.net" ];
};
```

```sh
kinit alice                      # the card's PIN, once
ssh alice@desktop.ad.example.com # no prompt
klist                            # host/desktop.ad.example.com@AD.EXAMPLE.COM
```

- `ssh.server` turns on sshd from `openssh_gssapi`, with GSS-API sign-in and with password and keyboard-interactive sign-in off. It adds `sshd` to the PAM services, for the home directory and the access decision, but not the card: the card is in the remote user's reader.
- `ssh.client` offers the ticket to the hosts of `hostPatterns`. `krb5.conf` does not canonicalise names, so connect by a name the host's keytab holds: its FQDN in the realm, or one of its `join.extraHostNames`.
- sshd accepts a ticket for any principal in `/etc/krb5.keytab`, which holds only the machine's own.
- Who may sign in is SSSD's decision (`join.allowGroups`), at PAM's account stage. NixOS's own SSSD rule is `sufficient`, so a refusal would fall through to `pam_unix`, which passes a local account of the same name. The module adds a rule ahead of it that makes SSSD's refusal final for every PAM service of the join; a user SSSD does not know, such as a local administrator, goes on to `pam_unix` as before.

**Over Tailscale.** The machines need the KDC: list it in `kdcs` by an address or name the tailnet reaches. A machine reached by its MagicDNS name needs that name in `join.extraHostNames` before it joins, so its computer account and keytab hold `host/<that name>`; or reach it by its AD name, resolved to its tailnet address (split DNS, or `networking.hosts`).

**Delegation.** By default the TGT stays where `kinit` ran, so a session on the desktop cannot reach a third machine as the user. To let it, the DC names the machines it trusts, and the client asks to delegate:

```nix
services.samba-dc.server.delegation.hosts = [ "desktop" ]; # on the DC
services.samba-dc.client.ssh.client.delegate = true;        # on the laptop
```

`delegate` makes tickets forwardable and sets `enforce_ok_as_delegate`: the Kerberos library forwards the TGT only to a host whose ticket the KDC marks ok-as-delegate, which it does for the computers of `delegation.hosts`. A host the DC does not trust gets no TGT, whatever the client's settings. sshd removes a forwarded TGT when the session ends. This is unconstrained delegation: root on a trusted machine can act as anyone signed in to it with a forwarded TGT, for the ticket's lifetime. A machine joins after the DC starts, so restart `samba-dc-delegation` after its join.

**Revocation.** Disabling a user on the DC stops new tickets: a TGT taken before gets no ticket for another machine. A ticket already issued, and a session already open, last until they end. Removing the card ends nothing either; `kdestroy` does, so run it when the screen locks.

## Tested

- `server-authentik` (VM), with `domain.upnSuffix = "example.com"`: the DC exports the keytab with AES keys only, and authentik applies the blueprint. The DC lists the suffix and gives each user its UPN, and every authentik username is the UPN. A ticket asked for by the enterprise name (`kinit --enterprise testuser@example.com`) signs in over SPNEGO as the same user as one asked for by the login. The LDAP source syncs a user, a disabled user (inactive) and a group, and not the Administrator. A user with a ticket from its certificate signs in over SPNEGO. With no ticket the answer is 401, and a principal with no authentik user gets no session. A confidential and a public OIDC application become providers. The SPNEGO-signed-in user runs the authorization code flow with PKCE for the confidential one; the token endpoint takes the secret from its file and refuses a wrong one, and userinfo has the user's login, mail and groups. A staff-only application with `offlineAccess` off signs a staff member in with no refresh token; a user outside staff gets no code for it, and does get one for an open application. Once that user is disabled on the DC and the LDAP source has synced, its refresh token is refused.
- `client-smartcard` (VM): with SoftHSM standing in for the card, `kinit testuser` with the PIN alone gives a ticket, and a wrong PIN gives none. `/etc/krb5.conf` and Chromium's policy say what they should.
- `client-join` (VM): the DC grants a declared group the right to add machines. A member joins a machine with the PIN alone. SSSD resolves the user, its group, its home and its shell, and its mapping rule gives the DC's `altSecurityIdentities` value. The user signs in at the console with the card's PIN and gets a home directory and a ticket; a wrong PIN is refused. A scripted greeter speaks greetd's protocol as a graphical one does: greetd relays a secret "PIN" prompt, and the session it starts has a ticket.
- `client-ssh` (VM): a DC, a desktop and a laptop. Before the join, a local user passes PAM's account stage. A staff member joins the desktop with the card, and its keytab and computer account hold the extra host name. After the join, `samba-dc-delegation` trusts the desktop. At PAM's account stage a staff member and a local user pass, and a domain user outside staff is refused although a local account has its name. From the laptop, the staff member's `ssh` needs no prompt; its ticket for the desktop is marked ok-as-delegate, the session has a forwarded TGT, and sshd removes it at the end. With the desktop's trust removed, no TGT is forwarded, and the unit restores it. sshd offers no password sign-in. The outsider's ticket is refused. SSH by the extra name works. A TGT taken before the user is disabled gets no new ticket.
- `client-assertions` (evaluation): the SSH and PAM wiring: sshd's settings and package, the access rule ahead of NixOS's in each stack, no card rule for sshd, forwardable tickets only with `delegate`, and `samba-dc-join`'s extra principals.
- `authentik-assertions` (evaluation): the module's rules and its unit wiring, and each application's access policy and refresh-token settings in the blueprint.

## Not tested, and not built

- Not tested: a passkey sign-in, which needs a browser and an authenticator; a physical card and `pcscd`; a real browser's Negotiate; a graphical greeter's or a lock screen's screen; Tailscale itself (the test's "tailnet" name is a hosts entry). The console and greetd's protocol are tested.
- With polkit on, `pcscd` lets only active sessions reach the reader, and SSSD reads the card before the session exists. The client module adds a polkit rule that lets any local process reach the reader; the card still needs its PIN. It is not tested, because SoftHSM stands in for the card.
- Not built: signing in with the card and no user name (the display manager picks the user from the card), and sign-in while the DC is unreachable (`cache_credentials` is off, so the KDC checks the card at every sign-in).
- authentik's Kerberos source is marked preview upstream. The blueprint is written for the authentik version authentik-nix pins (2026.11 when this was written).
