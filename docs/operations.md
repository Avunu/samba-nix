---
title: Operations
description: Certificates and renewal, the password policy, the reset right for a sign-in service, the state directory, and what to do when a unit fails.
order: 4
tags: [operations, tls, password-policy, troubleshooting]
updated: 2026-12-16
---

## Certificates

With `tls.acme.enable`, nixpkgs' ACME module requests and renews the certificate through Cloudflare DNS-01, using the `tlsserver` profile (45-day certificates) by default. After each issue or renewal, samba-nix copies the full chain, the key and the chain into `<stateDir>/private/tls/` and runs `smbcontrol ldap_server reload-certs`, so the DC picks them up without a restart. To try it without touching production rate limits, set `tls.acme.server` to Let's Encrypt's staging directory.

With your own files, replace all three (`cert.pem`, `key.pem`, `ca.pem`) together and run `sudo smbcontrol ldap_server reload-certs`. `cert.pem` must hold the full chain.

Before every start, `samba-dc` checks that the three files exist, that `key.pem` is mode `0600` and owned by root, and that the key matches the certificate. A bad key would otherwise take the whole DC down, so the unit refuses to start instead and says which check failed.

## Password policy

`samba-dc-configure` applies `passwordPolicy` on every start. The defaults:

| Setting | Default | Option |
| --- | --- | --- |
| minimum length | 12 | `passwordPolicy.minLength` |
| complexity rules | off, so passphrases work | `passwordPolicy.complexity` |
| lockout | 10 failures, 15 minutes | `passwordPolicy.lockoutThreshold`, `lockoutDuration` |
| maximum age | never expires | `passwordPolicy.maxAgeDays` |
| minimum age | 0, always | not configurable |
| history | 24 passwords | not configurable |

The minimum age stays 0 so that a user can change a password that was just reset.

## The reset right

A password-reset service needs to reset staff passwords, and nothing else. Set `resetRight.scopeDn` and samba-nix creates a bind account (`resetRight.bindAccount`, by default `svc-authelia`) with the password in `resetRight.bindPasswordFile`, and grants it the reset-password right on user objects under that OU:

```nix
services.samba-dc.server.resetRight = {
  scopeDn = "OU=Staff,DC=ad,DC=example,DC=com";
  bindPasswordFile = config.age.secrets.samba-bind.path;
};
```

The scope must lie strictly under the base DN: Samba has no AdminSDHolder, so a grant on the domain root would reach the administrators too. Keep administrator accounts outside the scope OU.

> [!NOTE]
> The bind account's password is set once, when the account is created; rotate it by hand with `samba-tool user setpassword`. Setting `scopeDn` back to `null` stops samba-nix granting the right but does not revoke a grant already made.

## The state directory

Everything the DC keeps (the directory database, sysvol, the TLS files) is under `stateDir`, `/var/lib/samba` by default. Back it up as a whole, and move the DC to another host by moving that directory with it.

> [!CAUTION]
> Provisioning creates a new domain whenever `stateDir` holds no domain yet. If the state lives on a separate dataset that is not mounted at boot, the host provisions a new, empty domain in the empty directory. Make the units wait for the mount, for example with `systemd.services.samba-dc-provision.unitConfig.RequiresMountsFor = [ "/var/lib/samba" ];`.

Provisioning records the realm and NetBIOS name in `<stateDir>/samba-dc-identity.json`. It refuses to start if they no longer match the configuration, or if a database exists without that record.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Evaluation fails: "Sign-in through Authelia was a stub and is removed" | `server.authelia.enable` is set. Remove it; see [Smart cards and web sign-in](sign-in.md) for authentik. |
| `authentik` or `authentik-worker` fails to start: a credential file is missing | `samba-dc-configure` has not exported the keytab yet, or `authentik.bindPasswordFile` is missing. Check `journalctl -u samba-dc-configure`. |
| authentik's Kerberos button answers "SPNEGO authentication required" | The browser sent no ticket: run `klist`, and check that the host is in `client.browser.negotiateHosts` and that the browser is enabled with that policy. |
| `samba-dc` fails before starting, naming a file in `private/tls` | A certificate file is missing, has the wrong mode, or does not match the key. Fix the file, or check `journalctl -u acme-<domain>` for the ACME request. |
| `samba-dc-provision` fails: "realm and netbiosName cannot change" | The configuration names a different domain from the one in `stateDir`. Restore the original names. |
| `samba-dc-provision` fails: "sam.ldb exists without ..." | `stateDir` holds a database samba-nix did not provision. samba-nix will not provision over it. |
| `samba-dc-reconcile` fails: "invalid config" | The declared directory breaks a [rule](users-and-groups.md#rules) that evaluation did not catch. The message names the field. |
| Clients cannot reach the DC | Check that the host has `hostIp` on an interface and that the firewall allows the AD ports. |
