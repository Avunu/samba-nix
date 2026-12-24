---
title: Users and groups
description: Declare staff accounts and POSIX groups, give users a first password, and know what the reconciler changes and what it leaves alone.
order: 2
tags: [users, groups, reconciler, posix, upn]
updated: 2026-12-21
---

Users and groups are declared in `services.samba-dc.server.users` and `.groups`. After the DC starts, `samba-dc-reconcile` makes the directory match: it creates what is missing and corrects the attributes that differ. It runs at boot and whenever a rebuild changes the declared accounts.

```nix
services.samba-dc.server = {
  groups = {
    staff.gidNumber = 10000;
    admins = {
      gidNumber = 10001;
      description = "Server administrators";
    };
  };
  users = {
    alice = {
      displayName = "Alice Example";
      mail = "alice@example.com";
      uidNumber = 10001;
      gidNumber = 10000;
      groups = [ "staff" "admins" ];
    };
    bob = {
      mail = "bob@example.com";
      uidNumber = 10002;
      gidNumber = 10000;
      groups = [ "staff" ];
      disabled = true;
    };
  };
};
```

## Rules

Evaluation fails, before anything reaches the DC, unless:

- every user and group name is a POSIX login: lower case, a letter first, at most 20 of `a-z`, `0-9`, `.`, `_` and `-`, not ending in `.`;
- no name is both a user and a group;
- every `uidNumber` and `gidNumber` is at least 10000, user `uidNumber`s are unique and group `gidNumber`s are unique;
- every group a user lists, and every member a group lists, is declared. Membership can be written on either side; the reconciler takes the union.

`mail`, `uidNumber` and `gidNumber` are required. `displayName` defaults to the login, `loginShell` to `/bin/bash` and `unixHome` to `/home/<login>`. See [Options](options.md#users) for every field.

`ipPhone` is a user's extension and `telephoneNumber` their public number in E.164, for a telephone system and an address book that read the directory. Both are optional, and no two users may have the same one.

Users are created in `domain.usersOu` (by default `OU=Staff` under the base DN), and groups in `CN=Users` as global security groups.

## Signing in with an email address

A user's UPN is the name they sign in with: `<login>@<the realm in lower case>` unless you say otherwise. To have them sign in with their email address while the realm stays a subdomain, such as `AD.EXAMPLE.COM`, set `domain.upnSuffix`:

```nix
services.samba-dc.server.domain.upnSuffix = "example.com";
```

The reconciler then adds `example.com` to the forest's `uPNSuffixes` and gives every declared user the UPN `<login>@example.com`. With PKINIT, each certificate names that UPN. In authentik the username is the UPN too, and `kinit --enterprise alice@example.com` (Heimdal; `kinit -E` with MIT) gets a ticket by it. The login before the `@` is still the account's name: the POSIX login, `kinit alice`, and the part of the address that must match.

The UPN is the login and the suffix, so it equals the user's address only when the address's local part is the login. The reconciler does not compare it with `mail`.

## What the reconciler changes

- It creates missing users and groups, and the users' OU.
- It sets the attributes that differ: `displayName`, `mail`, `uidNumber`, `gidNumber`, `loginShell`, `unixHomeDirectory`, `gecos` and the disabled flag on users, `ipPhone` and `telephoneNumber` on a user who declares them, `userPrincipalName` with `domain.upnSuffix`, and `description` and `gidNumber` on groups.
- With `domain.upnSuffix`, it adds the suffix to the forest's `uPNSuffixes`, keeping any other.
- It adds missing group members, and keeps each group's `memberUid` equal to the logins of its members.

It **never deletes or removes**. A user taken out of the configuration stays in the directory, and so does a member taken out of a group. To lock someone out, set `disabled = true`; remove the account or membership by hand with `samba-tool` if you need it gone.

To see what it would do without writing anything, set `reconcile.dryRun = true`. The unit then logs the pending changes and exits 2, which systemd counts as success. Run it again by hand at any time:

```sh
sudo systemctl start samba-dc-reconcile
journalctl -u samba-dc-reconcile
```

Each change is one JSON line with `action`, `kind`, `name`, `dn`, `attribute`, `old`, `new` and `applied`.

## First passwords

A new user is created with a random password that is never stored or logged, so nobody can sign in as them until a password is set. With smart cards there is no password to set: see [Smart cards and web sign-in](sign-in.md). Otherwise, a password-reset service can use the [reset right](operations.md#the-reset-right), or set a first password on the DC:

```sh
sudo samba-tool user setpassword alice --must-change-at-next-login
```

Setting a password re-enables a disabled account. The reconciler disables it again on its next run.
