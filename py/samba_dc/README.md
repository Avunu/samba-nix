# samba-dc-reconcile

Makes a running Samba AD domain controller match the declared directory. The declaration
is the JSON that `modules/server.nix` renders into the Nix store. It holds no secret.

```
samba-dc-reconcile --config PATH [--url URL] [--smb-conf PATH] [--dry-run]
```

| Exit | Meaning |
|---|---|
| 0 | Converged: nothing was pending, or every pending change was applied. |
| 1 | Error: the config is invalid, the DC cannot be read, or a change failed. |
| 2 | Changes pending on a `--dry-run`. Nothing was written. |

One JSON object per change goes to stdout, with the keys `action`, `applied`, `attribute`,
`dn`, `kind`, `name`, `new` and `old`. Error text goes to stderr.

## What it does

- Creates the users' OU if it is missing.
- Creates missing groups in `CN=Users` under the base DN, and users in `usersOu`.
- Writes only the attributes that differ: `displayName`, `mail`, `uidNumber`, `gidNumber`,
  `loginShell`, `unixHomeDirectory`, `gecos` (the display name), `ipPhone` and `telephoneNumber` where declared, `disabled`, and the group's
  `description` and `gidNumber`.
- Adds missing group members (`member`), and sets `memberUid` to the sorted logins of the
  members who are users.
- Never deletes. Pruning is off.

A new user gets a generated password (`secrets.token_urlsafe`, 32 characters). It is passed
to `samdb.newuser` and discarded. Nobody holds it, and it never reaches the output or the
log. The first password is set on the DC or by a reset service; a smart-card user gets none.

## Transport

The default URL is `ldapi://`, the privileged socket `ldap_priv/ldapi` under the DC's
`private dir`, bound with the system session. The non-privileged socket gives
root an anonymous session that cannot write. `--smb-conf` defaults to `SMB_CONF_PATH` or
Samba's default path.

## Layout

- `config.py`: the contract's parser and validator. No Samba.
- `model.py`: the live directory and the change record. No Samba.
- `plan.py`: the planner, which compares the two. Pure.
- `directory.py`: the live backend, the only module that imports Samba.
- `cli.py`: the command line. Samba is imported only for a live run.

The Python is Samba's Python (3.14 in nixpkgs), kept compatible with 3.11. It has no runtime
dependencies from PyPI.

## Tests

`tests/test_*.py` at the repository root cover the config, the planner and the output,
without a DC. `tests/reconciler-unit.nix` runs them with `unittestCheckHook`.
`tests/reconciler.nix` is the VM test against a live DC.
