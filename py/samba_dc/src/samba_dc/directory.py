"""The live half of the reconciler: read a DC into a Directory, and apply planned changes.

This is the only module that imports Samba. cli.py imports it only for a live run, so
the planner and the unit tests run without a Samba build.

Transport: the privileged ldapi socket, ldap_priv/ldapi, under the DC's
private directory, bound with the system session. The non-privileged socket gives root
an anonymous session that cannot write.

Passwords: a new user gets a generated password, which goes to samdb.newuser and nowhere
else. It is not kept, logged or written to the output. A new user who has a smart-card
certificate gets no password at all: it is created with UF_SMARTCARD_REQUIRED and no
password is passed to samdb.newuser. Existing users are never given a
password (samdb.setpassword clears the disabled flags).
"""

from __future__ import annotations

import secrets
from urllib.parse import quote

import ldb
from samba.auth import system_session
from samba.credentials import Credentials
from samba.dsdb import GTYPE_SECURITY_GLOBAL_GROUP
from samba.param import LoadParm
from samba.samdb import SamDB

from samba_dc.config import Config
from samba_dc.model import (
    UF_ACCOUNTDISABLE,
    UF_NORMAL_ACCOUNT,
    UF_SMARTCARD_REQUIRED,
    Change,
    Directory,
    LiveGroup,
    LiveUser,
    norm_dn,
)

# token_urlsafe(24) is 32 characters, well above the domain minimum of 12.
GENERATED_PASSWORD_BYTES = 24

USER_ATTRIBUTES = [
    "sAMAccountName",
    "displayName",
    "mail",
    "uidNumber",
    "gidNumber",
    "loginShell",
    "unixHomeDirectory",
    "gecos",
    "ipPhone",
    "telephoneNumber",
    "userPrincipalName",
    "userAccountControl",
    "altSecurityIdentities",
]
GROUP_ATTRIBUTES = ["sAMAccountName", "description", "gidNumber", "member", "memberUid"]


def default_url(lp: LoadParm) -> str:
    """The privileged ldapi socket, from the DC's own `private dir`."""
    private_dir = lp.get("private dir")
    return "ldapi://" + quote(f"{private_dir}/ldap_priv/ldapi", safe="")


def connect(smb_conf: str | None, url: str | None) -> SamDB:
    """Open the DC as the system. `smb_conf` None means the default smb.conf path."""
    lp = LoadParm()
    if smb_conf is None:
        lp.load_default()
    else:
        lp.load(smb_conf)
    creds = Credentials()
    creds.guess(lp)
    return SamDB(
        url=url or default_url(lp),
        session_info=system_session(),
        credentials=creds,
        lp=lp,
    )


def read_directory(db: SamDB, base_dn: str) -> Directory:
    """Everything under the base DN that the reconciler manages, read in four searches."""
    ous = frozenset(
        norm_dn(str(msg.dn))
        for msg in db.search(
            base=base_dn,
            scope=ldb.SCOPE_SUBTREE,
            expression="(objectClass=organizationalUnit)",
            attrs=["distinguishedName"],
        )
    )

    users: dict[str, LiveUser] = {}
    for msg in db.search(
        base=base_dn,
        scope=ldb.SCOPE_SUBTREE,
        expression="(&(objectClass=user)(!(objectClass=computer)))",
        attrs=USER_ATTRIBUTES,
    ):
        name = _value(msg, "sAMAccountName")
        if name is None:
            continue
        uac = _int(msg, "userAccountControl")
        # Samba matches sAMAccountName case-insensitively, so the key is the lower-case name.
        users[name.lower()] = LiveUser(
            name=name,
            dn=str(msg.dn),
            user_account_control=UF_NORMAL_ACCOUNT if uac is None else uac,
            display_name=_value(msg, "displayName"),
            mail=_value(msg, "mail"),
            uid_number=_int(msg, "uidNumber"),
            gid_number=_int(msg, "gidNumber"),
            login_shell=_value(msg, "loginShell"),
            unix_home=_value(msg, "unixHomeDirectory"),
            gecos=_value(msg, "gecos"),
            ip_phone=_value(msg, "ipPhone"),
            telephone_number=_value(msg, "telephoneNumber"),
            upn=_value(msg, "userPrincipalName"),
            alt_security_identities=tuple(
                sorted(_values(msg, "altSecurityIdentities"))
            ),
        )

    groups: dict[str, LiveGroup] = {}
    for msg in db.search(
        base=base_dn,
        scope=ldb.SCOPE_SUBTREE,
        expression="(objectClass=group)",
        attrs=GROUP_ATTRIBUTES,
    ):
        name = _value(msg, "sAMAccountName")
        if name is None:
            continue
        groups[name.lower()] = LiveGroup(
            name=name,
            dn=str(msg.dn),
            description=_value(msg, "description"),
            gid_number=_int(msg, "gidNumber"),
            member_dns=frozenset(norm_dn(member) for member in _values(msg, "member")),
            member_uids=tuple(sorted(_values(msg, "memberUid"))),
        )

    partitions = db.search(
        base=f"CN=Partitions,CN=Configuration,{base_dn}",
        scope=ldb.SCOPE_BASE,
        attrs=["uPNSuffixes"],
    )
    upn_suffixes = frozenset(
        suffix.lower() for msg in partitions for suffix in _values(msg, "uPNSuffixes")
    )

    return Directory(ous=ous, users=users, groups=groups, upn_suffixes=upn_suffixes)


class Applier:
    """Applies planned changes to one DC, in the order the planner gave them."""

    def __init__(self, db: SamDB, config: Config, live: Directory) -> None:
        self._db = db
        self._config = config
        # Where each login lives, so a member is added at its real DN. A user created in
        # this run is added to this map by _create_user before any member change uses it.
        self._user_dns: dict[str, str] = {
            name: user.dn for name, user in live.users.items()
        }

    def apply(self, change: Change) -> None:
        """Make one change. Raises on failure; the caller stops and reports it."""
        if change.action == "create":
            if change.kind == "ou":
                self._db.create_ou(change.dn)
            elif change.kind == "user":
                self._create_user(change)
            elif change.kind == "group":
                self._create_group(change)
            else:
                raise ValueError(f"cannot create a {change.kind}")
        elif change.action == "set":
            self._set(change)
        elif change.action == "add" and change.kind == "partitions":
            # Add-only: a suffix the declaration does not name is kept.
            if change.attribute is None:
                raise ValueError("an add to the partitions needs an attribute")
            values = [_str_value(item) for item in _list(change.new)]
            self._modify(change.dn, change.attribute, values, ldb.FLAG_MOD_ADD)
        elif change.action == "add":
            self._add_members(change)
        else:
            raise ValueError(f"unknown action {change.action!r}")

    def _create_user(self, change: Change) -> None:
        attrs = _attributes(change)
        # A user with a certificate is created with no password at all: samdb.newuser sets
        # UF_SMARTCARD_REQUIRED and skips the password, so none is kept and none is set.
        smart_card = attrs.get("smartCardRequired") is True
        password = (
            None if smart_card else secrets.token_urlsafe(GENERATED_PASSWORD_BYTES)
        )
        # newuser with a password leaves the account enabled, with pwdLastSet set.
        self._db.newuser(
            change.name,
            password,
            userou=self._config.users_container(),
            mailaddress=_str_value(attrs["mail"]),
            uidnumber=_int_value(attrs["uidNumber"]),
            gidnumber=_int_value(attrs["gidNumber"]),
            gecos=_str_value(attrs["gecos"]),
            loginshell=_str_value(attrs["loginShell"]),
            unixhome=_str_value(attrs["unixHomeDirectory"]),
            setpassword=True,
            smartcard_required=smart_card,
        )
        self._user_dns[change.name] = change.dn
        self._replace(change.dn, "displayName", _str_value(attrs["displayName"]))
        for attribute in ("ipPhone", "telephoneNumber"):
            if attribute in attrs:
                self._replace(change.dn, attribute, _str_value(attrs[attribute]))
        # newuser gives the user <login>@<DNS domain>; a declared suffix replaces it.
        if "userPrincipalName" in attrs:
            self._replace(
                change.dn, "userPrincipalName", _str_value(attrs["userPrincipalName"])
            )
        if attrs["disabled"] is True:
            self._write_uac(change.dn, UF_ACCOUNTDISABLE, on=True)
        if "altSecurityIdentities" in attrs:
            self._set_values(
                change.dn,
                "altSecurityIdentities",
                [_str_value(item) for item in _list(attrs["altSecurityIdentities"])],
            )

    def _create_group(self, change: Change) -> None:
        attrs = _attributes(change)
        # The type samba-tool group add uses by default: a global security group.
        self._db.newgroup(
            change.name,
            grouptype=GTYPE_SECURITY_GLOBAL_GROUP,
            description=_str_value(attrs["description"]),
            gidnumber=_int_value(attrs["gidNumber"]),
        )

    def _set(self, change: Change) -> None:
        if change.attribute is None:
            raise ValueError("a set needs an attribute")
        if change.attribute == "disabled":
            self._write_uac(change.dn, UF_ACCOUNTDISABLE, on=bool(change.new))
        elif change.attribute == "smartCardRequired":
            self._write_uac(change.dn, UF_SMARTCARD_REQUIRED, on=bool(change.new))
        elif change.attribute in ("memberUid", "altSecurityIdentities"):
            self._set_values(
                change.dn,
                change.attribute,
                [_str_value(item) for item in _list(change.new)],
            )
        else:
            self._replace(change.dn, change.attribute, str(change.new))

    def _add_members(self, change: Change) -> None:
        member_dns: list[str] = []
        for item in _list(change.new):
            login = _str_value(item)
            member_dns.append(self._user_dns.get(login) or self._config.user_dn(login))
        self._modify(change.dn, "member", member_dns, ldb.FLAG_MOD_ADD)

    def _write_uac(self, dn: str, bit: int, *, on: bool) -> None:
        """Set or clear one userAccountControl bit, keeping every other bit."""
        res = self._db.search(
            base=dn, scope=ldb.SCOPE_BASE, attrs=["userAccountControl"]
        )
        current = _int(res[0], "userAccountControl")
        if current is None:
            current = UF_NORMAL_ACCOUNT
        wanted = (current | bit) if on else (current & ~bit)
        self._replace(dn, "userAccountControl", str(wanted))

    def _replace(self, dn: str, attribute: str, value: str) -> None:
        self._modify(dn, attribute, [value], ldb.FLAG_MOD_REPLACE)

    def _set_values(self, dn: str, attribute: str, values: list[str]) -> None:
        # Replacing with no values would also work, but deleting says what is meant.
        flag = ldb.FLAG_MOD_REPLACE if values else ldb.FLAG_MOD_DELETE
        self._modify(dn, attribute, values, flag)

    def _modify(self, dn: str, attribute: str, values: list[str], flag: int) -> None:
        msg = ldb.Message()
        msg.dn = ldb.Dn(self._db, dn)
        msg[attribute] = ldb.MessageElement(values, flag, attribute)
        self._db.modify(msg)


def _attributes(change: Change) -> dict[str, object]:
    if not isinstance(change.new, dict):
        raise TypeError(
            f"a create of {change.kind} {change.name!r} needs its attributes"
        )
    return change.new


def _list(value: object) -> list[object]:
    if not isinstance(value, list):
        raise TypeError("expected a list")
    return value


def _str_value(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("expected a string")
    return value


def _int_value(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("expected an integer")
    return value


def _as_text(item: object) -> str:
    if isinstance(item, bytes):
        return item.decode("utf-8")
    return str(item)


def _values(msg: ldb.Message, attribute: str) -> list[str]:
    if attribute not in msg:
        return []
    return [_as_text(item) for item in msg[attribute]]


def _value(msg: ldb.Message, attribute: str) -> str | None:
    values = _values(msg, attribute)
    return values[0] if values else None


def _int(msg: ldb.Message, attribute: str) -> int | None:
    value = _value(msg, attribute)
    return None if value is None else int(value)
