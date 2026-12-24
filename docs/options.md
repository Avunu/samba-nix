---
title: Options
description: Every option of the server, authentik and client modules, with its default.
order: 5
tags: [reference, options]
updated: 2026-12-21
---

The server's options are under `services.samba-dc.server`; the authentik and client modules' are listed at the end. Options marked "fixed at provision" are read only when the domain is first created.

## Domain and host

| Option | Default | Description |
| --- | --- | --- |
| `enable` | `false` | Run the domain controller on this host. |
| `domain.realm` | required | The Kerberos realm, such as `AD.EXAMPLE.COM`. The base DN is derived from it. Fixed at provision. |
| `domain.netbiosName` | required | The NetBIOS domain name, such as `EXAMPLE`. Fixed at provision. |
| `domain.functionLevel` | `"2016"` | The domain functional level. Fixed at provision. |
| `domain.baseSchema` | `"2019"` | The AD base schema. Fixed at provision. |
| `domain.upnSuffix` | `null` | An alternative UPN suffix, such as `example.com`: users sign in as `<login>@<suffix>`, their email address when it matches, while the realm stays `domain.realm`. The reconciler adds it to the forest's `uPNSuffixes` and gives every declared user that UPN; under PKINIT each certificate must name it, and authentik's usernames are the UPN. `null` leaves each UPN as Samba made it, `<login>@<the realm in lower case>`. See [Users and groups](users-and-groups.md#signing-in-with-an-email-address). |
| `domain.usersOu` | `"OU=Staff,<base DN>"` | Where users are created. Must lie under the base DN. |
| `hostIp` | required | The DC's address. Samba binds to it alone; the host must already have it. |
| `hostName` | `"dc1"` | The DC's host name, so its DNS name is `dc1.<realm in lower case>`. |
| `adminPasswordFile` | required | A file, outside the Nix store, holding the `Administrator` password. Read at provision. |
| `stateDir` | `"/var/lib/samba"` | Where the DC keeps its database, sysvol and TLS files. |
| `dns.backend` | `"SAMBA_INTERNAL"` | Samba's internal DNS server, the only backend offered. |
| `package` | Samba 4.25.3 | The Samba build, with the DC and LDAP features. |
| `logLevel` | `null` | Samba's log level: a general level, then `class:level` pairs, such as `"0 auth_audit:2 kerberos:3"`. `null` leaves Samba's default. With a level set, the journal under the `samba` identifier gets each line the level allows, up to level 9, and `/var/log/samba/log.samba` keeps only errors. A failed sign-in is an `auth_audit` line at level 2, with the account and the client's address, so the level must include `auth_audit:2`. The server-log check covers the example level only: it finds no password in the journal or the file at that level. |
| `firewall.enable` | `false` | Accept inbound TCP 88 and TCP 636 addressed to `hostIp`, as an nftables rule in `networking.firewall.extraInputRules`. Nothing else is opened. This is host-wide: it selects the nftables firewall backend and sets `networking.nftables.enable`, so the NixOS nftables service runs for the whole host, not only for this rule. Needs `networking.firewall.enable`. |

## TLS

| Option | Default | Description |
| --- | --- | --- |
| `tls.acme.enable` | `false` | Issue and renew the certificate with Let's Encrypt. When off, the files in `<stateDir>/private/tls/` are yours to provide. |
| `tls.acme.acceptTerms` | `false` | Accept the Let's Encrypt subscriber agreement. Required with `enable`. |
| `tls.acme.domain` | `null` | The name on the certificate, such as `dc1.ad.example.com`. Required with `enable`. |
| `tls.acme.credentialFiles` | `{ }` | The Cloudflare token files: `CF_DNS_API_TOKEN_FILE` and `CF_ZONE_API_TOKEN_FILE`. |
| `tls.acme.dnsResolver` | `"1.1.1.1:53"` | The resolver used for the DNS-01 checks. |
| `tls.acme.profile` | `"tlsserver"` | The Let's Encrypt profile; `tlsserver` issues 45-day certificates. |
| `tls.acme.server` | `null` | The ACME directory URL. `null` is production Let's Encrypt. |

## Password policy

| Option | Default | Description |
| --- | --- | --- |
| `passwordPolicy.minLength` | `12` | The minimum password length. |
| `passwordPolicy.complexity` | `false` | AD's complexity rules. Off allows passphrases. |
| `passwordPolicy.lockoutThreshold` | `10` | Failed attempts before an account locks. |
| `passwordPolicy.lockoutDuration` | `15` | Minutes an account stays locked. |
| `passwordPolicy.maxAgeDays` | `0` | Days before a password expires; `0` is never. |

## Reset right

| Option | Default | Description |
| --- | --- | --- |
| `resetRight.scopeDn` | `null` | The OU whose users the bind account may reset. Must lie strictly under the base DN. `null` grants nothing. Must be `null` with `pkinit.enable`: a password set on a smart-card account would reopen password sign-in over LDAP and NTLM, which the Kerberos policy check does not cover (inferred, not tested). |
| `resetRight.bindAccount` | `"svc-authelia"` | The bind account that holds the right. |
| `resetRight.bindPasswordFile` | `null` | A file holding the bind account's password. Required when `scopeDn` is set. |

## Join right

| Option | Default | Description |
| --- | --- | --- |
| `joinRight.groups` | `[ ]` | Groups whose members may join machines with their own credentials (`samba-dc-join`): each may create computer accounts in `CN=Computers`. Samba does not enforce Windows' ten-machine quota. Removing a group does not revoke the right. Applied by `samba-dc-join-right`, after the reconciler. |

## Delegation

| Option | Default | Description |
| --- | --- | --- |
| `delegation.hosts` | `[ ]` | Computers trusted for delegation, by name without the `$`. The KDC marks tickets to them ok-as-delegate, so a client with `ssh.client.delegate` forwards its TGT to them and nowhere else. This is unconstrained delegation: root on such a computer can act as anyone who signs in to it with a forwarded TGT, for the ticket's lifetime. Applied by `samba-dc-delegation`, which skips a computer that has not joined yet: restart it after a join. A computer taken off the list loses the trust the unit gave it; a flag set by other means is left alone. Emptying the list removes the unit and leaves the flags: clear them with `samba-tool delegation for-any-service <name>$ off`. |

## PKINIT

PKINIT is the smart-card sign-in over Kerberos. With `pkinit.enable` off, none of these options is rendered or checked, and the DC is the same as without them. The realm is `domain.realm`: there is no separate realm option.

| Option | Default | Description |
| --- | --- | --- |
| `pkinit.enable` | `false` | Sign users in with smart-card certificates. On: the KDC serves PKINIT with the identity below, and each declared user has a certificate and no password, with `UF_SMARTCARD_REQUIRED` set. Needs `caFile`, `kdcCertificate`, `kdcKey`, and `certificateFile` for every user. Needs `resetRight.scopeDn = null`. |
| `pkinit.caFile` | `null` | The PEM CA certificates that sign the KDC's certificate and the user certificates. A file outside the Nix store and outside `<stateDir>/private/tls`, which the TLS sync rewrites. Read when the DC starts. |
| `pkinit.kdcCertificate` | `null` | The KDC's certificate: a PEM file outside the Nix store, read when the DC starts. The leaf needs the `id-pkinit-KPKdc` extended key usage (`1.3.6.1.5.2.3.5`), which Heimdal clients refuse without it, and the `id-pkinit-san` name `krbtgt/<REALM>@<REALM>`, which Heimdal clients refuse without it too (MIT clients check neither). A Let's Encrypt certificate carries neither (inferred, not checked against the profile), so the KDC needs its own certificate. The start check refuses a certificate outside its validity period, and checks neither usage nor name. |
| `pkinit.kdcKey` | `null` | The private key of `kdcCertificate`: an unencrypted RSA key of 2048 bits or more, in PEM, mode `0600`, owned by root, outside the Nix store. RSA is the only identity key type this build accepts (inferred from its ECDSA failure, not confirmed on hardware). |
| `pkinit.revocationList` | `null` | A PEM certificate revocation list, signed by a certificate in `caFile` and issued by the CA that issues the user certificates. With a list set, the KDC refuses a certificate whose revocation status it cannot determine, so the list must cover each user certificate's issuer. `null` checks no revocation. The KDC reads the list at start, so a new list needs a restart (inferred). |

The start check (`samba-dc-pkinit-check`, run before the DC starts) refuses a missing or empty file, a key that is encrypted, not RSA, under 2048 bits, or not mode `0600`, a key that does not match the certificate, a certificate without `digitalSignature` or the KPKdc usage, a CA certificate used as the KDC's, a certificate that does not chain to `caFile`, an expired certificate, and a revocation list that is not signed by `caFile`. It warns when the KDC's certificate expires within 30 days, and when the revocation list is past its `nextUpdate`.

## Reconciler

| Option | Default | Description |
| --- | --- | --- |
| `reconcile.enable` | `true` | Run `samba-dc-reconcile` after the DC starts. |
| `reconcile.dryRun` | `false` | Log the pending changes and write nothing. |
| `reconcile.package` | built from `package` | The reconciler. |

## Users

`users.<login>`, one per account:

| Option | Default | Description |
| --- | --- | --- |
| `mail` | required | The address for the first sign-in and for resets. |
| `uidNumber` | required | The POSIX user id, 10000 or more, unique. |
| `gidNumber` | required | The POSIX primary group id, 10000 or more. |
| `groups` | `[ ]` | Declared groups the user belongs to. |
| `displayName` | the login | The display name, also written to `gecos`. |
| `loginShell` | `"/bin/bash"` | The POSIX login shell. |
| `unixHome` | `"/home/<login>"` | The POSIX home directory. |
| `ipPhone` | `null` | The user's extension on the organisation's telephone system, 2 to 10 digits, unique. `null` leaves the attribute as it is in the directory. |
| `telephoneNumber` | `null` | The user's public number in E.164, such as `+15555550123`, unique. `null` leaves the attribute as it is in the directory. |
| `certificateFile` | `null` | The user's smart-card certificate: a PEM file outside the Nix store, read by the reconciler on each run. Its UPN must be `<login>@<realm>`, or `<login>@<domain.upnSuffix>` with a suffix, and it needs the clientAuth and smart-card logon extended key usages and an RSA key of 2048 bits or more. Required when `pkinit.enable` is on; must be `null` when it is off. |
| `disabled` | `false` | Disable the account. |

## Groups

`groups.<name>`, one per group:

| Option | Default | Description |
| --- | --- | --- |
| `gidNumber` | required | The POSIX group id, 10000 or more, unique among groups. |
| `members` | `[ ]` | Declared users in the group. |
| `description` | the name | The group's description. |

## authentik

`authentik.*` prepares the DC for authentik on the same host. `nixosModules.authentik` wires authentik itself: see [Smart cards and web sign-in](sign-in.md).

| Option | Default | Description |
| --- | --- | --- |
| `authentik.enable` | `false` | Create authentik's bind and service accounts, and export the `HTTP/<hostName>` keytab on every start of `samba-dc-configure`. Needs `hostName` and `bindPasswordFile`. |
| `authentik.hostName` | `null` | The name users reach authentik at, such as `auth.example.com`. Browsers ask for a ticket to `HTTP/<hostName>`. |
| `authentik.bindPasswordFile` | `null` | A file holding the bind account's password, outside the Nix store. |
| `authentik.bindAccount` | `"svc-authentik"` | The account the LDAP source binds as. It reads the directory and writes nothing. |
| `authentik.serviceAccount` | `"svc-authentik-http"` | The account that holds `HTTP/<hostName>`: AES keys only, a random password nobody keeps, never expires. |
| `authentik.keytabFile` | `<stateDir>/private/authentik/http.keytab` | Read only. Where the keytab is written, mode 0600, owned by root. |

The two accounts must differ from each other, from `resetRight.bindAccount` and from every declared user.

## nixosModules.authentik

Under `services.samba-dc.authentik`. Import it with authentik-nix's module and set `services.authentik.enable`.

| Option | Default | Description |
| --- | --- | --- |
| `ldap.uri` | `ldaps://<hostIp>` | The DC's LDAPS URI for the LDAP source. |
| `ldap.caFile` | `null` | A CA that authentik checks the DC's LDAPS certificate against. `null` does not check it; the connection stays on this host's own address. |
| `oidcApplications.<id>.allowGroups` | `[ ]` | The directory groups whose members may use the application, from `services.samba-dc.server.groups`. Anyone else gets no code. Empty: every user. |
| `oidcApplications.<id>.name` | the id | The application's display name in authentik. |
| `oidcApplications.<id>.offlineAccess` | `true` | Offer refresh tokens (`offline_access` and the `refresh_token` grant). A refresh token keeps the application's session going past the authentik session and the Kerberos ticket. |
| `oidcApplications.<id>.redirectUris` | required | The redirect URIs the client may use, compared exactly. At least one. |
| `oidcApplications.<id>.secretFile` | `null` | A file holding the client secret, outside the Nix store, read by authentik's worker. `null` is a public client (PKCE, no secret). |
| `setDefaultFlow` | `true` | Make the sign-in flow (Kerberos, passkey, or a password for local accounts) the default brand's authentication flow. |

## nixosModules.client

Under `services.samba-dc.client`.

| Option | Default | Description |
| --- | --- | --- |
| `enable` | `false` | Write `/etc/krb5.conf` for the realm. |
| `realm` | required | The realm, such as `AD.EXAMPLE.COM`. |
| `kdcs` | `[ ]` | The KDCs. Empty: found in DNS. |
| `smartCard.enable` | `false` | Run `pcscd`, install OpenSC, and make the card the default PKINIT identity, so `kinit <login>` asks for its PIN. |
| `smartCard.caFile` | `null` | The CA that signs the KDC's certificate. Required with `smartCard.enable`. Public, so a store path is fine. |
| `smartCard.pkcs11Module` | OpenSC's `opensc-pkcs11.so` | The PKCS#11 module that reads the card. |
| `smartCard.userCaFile` | `null` | The CA that signs users' card certificates, which SSSD checks a card against at sign-in. `null`: `smartCard.caFile`. |
| `browser.negotiateHosts` | `[ ]` | Hosts that Firefox and Chromium may send a ticket to, each mapped to the realm in `krb5.conf`. The policy applies where the browser is enabled. |
| `join.enable` | `false` | Join the domain and let its users sign in: SSSD (AD provider) for users and groups, PAM with the card first under `smartCard.enable`, and the `samba-dc-join` command. SSSD starts once `/etc/krb5.keytab` exists. |
| `join.domainController` | `null` | The DC's host name, as its `ldap/` principal names it. `null`: found in DNS. |
| `join.allowGroups` | `[ ]` | Groups whose members may sign in here. Empty: every user of the domain. |
| `join.extraHostNames` | `[ ]` | Other names the machine is reached by, such as a Tailscale MagicDNS name. `samba-dc-join` adds `host/<name>` to the computer account and its keytab, so SSH by that name gets a ticket. Takes effect at the join. |
| `join.pamServices` | `[ "login" ]` | The PAM services where domain users sign in. Each creates the home directory at first sign-in, makes SSSD's access decision (`allowGroups`) final even over a local account of the same name, and, with a card, asks for it first. greetd runs `login`'s stack and needs no entry; with `services.greetd.enable`, SSSD lets it use the card. Add a display manager with its own stack, such as `sddm`. `ssh.server` adds `sshd`, without the card. |
| `ssh.server.enable` | `false` | Let domain users sign in over SSH with a Kerberos ticket, checked against the join's keytab. Password and keyboard-interactive sign-in default to off. Needs `join.enable`. |
| `ssh.client.enable` | `false` | Offer the user's ticket to the hosts of `hostPatterns`, so `ssh` signs in with no key and no password. |
| `ssh.client.hostPatterns` | `[ "*.<realm>" ]` | The `ssh_config` Host patterns the ticket is offered to. |
| `ssh.client.delegate` | `false` | Forward the TGT to those hosts, only where the KDC marks the host ok-as-delegate (the server's `delegation.hosts`). Tickets become forwardable. |

## Removed

| Option | Instead |
| --- | --- |
| `authelia.enable` | A stub that never worked. Setting it fails evaluation; use `authentik` with `nixosModules.authentik`. |
