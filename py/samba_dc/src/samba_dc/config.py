"""The declared directory: the JSON that modules/server.nix renders.

Nix has already typed these values, but the reconciler writes them into a live
directory, so this module checks the shape and the cross references again. The
file holds no secret. A password is never a field of it.

Every object has exactly the fields the contract names. An unknown field is an
error, so a misspelt option fails here and not as a silent default.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

SCHEMA_VERSION = 1

# POSIX login names and sAMAccountNames for users and groups. Lower case, starts with a
# letter, at most 20 characters. The same name never names a user and a group, because
# sAMAccountName is unique across both in a domain.
# At most 20 characters, a letter first, and never a trailing dot: Samba 4.25 refuses an
# sAMAccountName that ends in '.' (samldb.c), so such a name would stop the run.
NAME_PATTERN = re.compile(r"[a-z](?:[a-z0-9._-]{0,18}[a-z0-9_-])?")
MAIL_PATTERN = re.compile(r"[^@\s,;<>\"]+@[^@\s,;<>\"]+")
SHELL_PATTERN = re.compile(r"/\S*")
DC_BASE_PATTERN = re.compile(r"DC=[^,=\s]+(?:,DC=[^,=\s]+)*", re.IGNORECASE)
OU_RDN_PATTERN = re.compile(r"OU=[^,=\s]+(?:,OU=[^,=\s]+)*", re.IGNORECASE)
# A Kerberos realm: dot-separated labels, as Nix's domain.realm is written.
REALM_PATTERN = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*")
# A UPN suffix: a DNS name of two labels or more, written in lower case.
UPN_SUFFIX_PATTERN = re.compile(
    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"
)
# An extension: what is dialled inside the organisation.
EXTENSION_PATTERN = re.compile(r"[0-9]{2,10}")
# A public number in E.164: a plus sign, the country code, at most 15 digits in all.
E164_PATTERN = re.compile(r"\+[1-9][0-9]{6,14}")
# An absolute path with no comma and no whitespace (the FILE: keystore splits on commas).
PATH_PATTERN = re.compile(r"/[^,\s]+")

# RFC 2307 ids are 32-bit. Zero is root's, so it is not offered to a user or a group.
ID_MIN = 1
ID_MAX = 4294967294

TOP_FIELDS = frozenset({"schema", "baseDn", "usersOu", "groups", "users"})
# pkinit is present only when services.samba-dc.server.pkinit.enable is on, upnSuffix only
# when domain.upnSuffix is set.
TOP_OPTIONAL = frozenset({"pkinit", "upnSuffix"})
PKINIT_FIELDS = frozenset({"realm"})
PKINIT_OPTIONAL = frozenset({"revocationList"})
GROUP_FIELDS = frozenset({"name", "description", "gidNumber", "members"})
USER_FIELDS = frozenset(
    {
        "name",
        "displayName",
        "mail",
        "uidNumber",
        "gidNumber",
        "loginShell",
        "unixHome",
        "groups",
        "disabled",
    }
)
# certificateFile is present only for a user with a smart-card certificate (required when pkinit
# is on), and the two numbers only for a user who has them.
USER_OPTIONAL = frozenset({"certificateFile", "ipPhone", "telephoneNumber"})


class ConfigError(ValueError):
    """The declared directory is not valid. The message names the field."""


@dataclass(frozen=True)
class Group:
    """A group in CN=Users under the base DN. `members` are the logins declared on it."""

    name: str
    description: str
    gid_number: int
    members: tuple[str, ...]


@dataclass(frozen=True)
class Pkinit:
    """The PKINIT settings. `realm` is domain.realm, which Nix derives; the UPN must name it.
    `revocation_list` is the CRL the DC reads, or None when no CRL is configured."""

    realm: str
    revocation_list: str | None


@dataclass(frozen=True)
class User:
    """A user in usersOu. `groups` are the group names this user declares. `certificate_file`
    is the user's smart-card certificate, read by the reconciler on each run. `ip_phone` (an
    extension) and `telephone_number` (E.164) are None when not declared, and then not written."""

    name: str
    display_name: str
    mail: str
    uid_number: int
    gid_number: int
    login_shell: str
    unix_home: str
    groups: tuple[str, ...]
    disabled: bool
    certificate_file: str | None = None
    ip_phone: str | None = None
    telephone_number: str | None = None


@dataclass(frozen=True)
class Config:
    """The validated declaration. Groups and users are sorted by name. `pkinit` is None when
    PKINIT is off. `upn_suffix` is the alternative UPN suffix every user signs in with, or
    None, which leaves each user's UPN as Samba made it."""

    base_dn: str
    users_ou: str
    groups: tuple[Group, ...]
    users: tuple[User, ...]
    pkinit: Pkinit | None = None
    upn_suffix: str | None = None

    def upn(self, name: str) -> str | None:
        """The UPN the reconciler gives a user, or None when it does not manage UPNs."""
        return None if self.upn_suffix is None else f"{name}@{self.upn_suffix}"

    def partitions_dn(self) -> str:
        """The forest's Partitions container, whose uPNSuffixes lists the alternative suffixes."""
        return f"CN=Partitions,CN=Configuration,{self.base_dn}"

    def user_dn(self, name: str) -> str:
        """The DN a user is created under. Used only when the user does not exist yet."""
        return f"CN={name},{self.users_ou}"

    def group_dn(self, name: str) -> str:
        """The DN a group is created under: CN=Users under the base DN."""
        return f"CN={name},CN=Users,{self.base_dn}"

    def users_container(self) -> str:
        """usersOu relative to the domain DN, as samdb.newuser takes it (OU=Staff)."""
        return self.users_ou[: len(self.users_ou) - len(self.base_dn)].rstrip(",")

    def member_logins(self, group: Group) -> frozenset[str]:
        """Every login that belongs to a group: listed on the group, or on the user."""
        logins = set(group.members)
        logins.update(user.name for user in self.users if group.name in user.groups)
        return frozenset(logins)


def load_config(path: Path) -> Config:
    """Read and validate the file at `path`. Raises ConfigError with the reason."""
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{path} is not UTF-8: {exc.reason}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    try:
        data = json.loads(text, object_pairs_hook=_object_without_duplicates)
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"{path} is not valid JSON (line {exc.lineno}): {exc.msg}"
        ) from exc
    except RecursionError as exc:
        raise ConfigError(f"{path} nests too deeply to read") from exc
    return parse_config(data)


def parse_config(data: object) -> Config:
    """Validate already-decoded JSON and return the declaration."""
    top = _object(data, "config", TOP_FIELDS, TOP_OPTIONAL)
    _integer(top["schema"], "schema", SCHEMA_VERSION, SCHEMA_VERSION)
    base_dn = _text(top["baseDn"], "baseDn", pattern=DC_BASE_PATTERN)
    users_ou = _text(top["usersOu"], "usersOu")
    _check_users_ou(users_ou, base_dn)
    pkinit = _pkinit(top["pkinit"], "pkinit") if "pkinit" in top else None
    upn_suffix = (
        _text(top["upnSuffix"], "upnSuffix", pattern=UPN_SUFFIX_PATTERN)
        if "upnSuffix" in top
        else None
    )

    groups = [
        _group(item, f"groups[{index}]")
        for index, item in enumerate(_list(top["groups"], "groups"))
    ]
    users = [
        _user(item, f"users[{index}]")
        for index, item in enumerate(_list(top["users"], "users"))
    ]

    _unique([group.name for group in groups], "group name")
    _unique([user.name for user in users], "user name")
    shared = {group.name for group in groups} & {user.name for user in users}
    if shared:
        raise ConfigError(f"{min(shared)!r} is both a user and a group")
    _unique([group.gid_number for group in groups], "group gidNumber")
    _unique([user.uid_number for user in users], "user uidNumber")

    group_names = {group.name for group in groups}
    user_names = {user.name for user in users}
    for user in users:
        for group_name in user.groups:
            if group_name not in group_names:
                raise ConfigError(
                    f"user {user.name!r} is in unknown group {group_name!r}"
                )
    for group in groups:
        for member in group.members:
            if member not in user_names:
                raise ConfigError(f"group {group.name!r} has unknown member {member!r}")
    for user in users:
        if pkinit is None and user.certificate_file is not None:
            raise ConfigError(
                f"user {user.name!r} has a certificateFile, but pkinit is not set"
            )
        if pkinit is not None and user.certificate_file is None:
            raise ConfigError(
                f"user {user.name!r} needs a certificateFile while pkinit is set"
            )

    return Config(
        base_dn=base_dn,
        users_ou=users_ou,
        groups=tuple(sorted(groups, key=lambda group: group.name)),
        users=tuple(sorted(users, key=lambda user: user.name)),
        pkinit=pkinit,
        upn_suffix=upn_suffix,
    )


def _group(value: object, where: str) -> Group:
    obj = _object(value, where, GROUP_FIELDS)
    name = _text(obj["name"], f"{where}.name", pattern=NAME_PATTERN)
    return Group(
        name=name,
        description=_text(obj["description"], f"{where}.description"),
        gid_number=_integer(obj["gidNumber"], f"{where}.gidNumber", ID_MIN, ID_MAX),
        members=tuple(sorted(_names(obj["members"], f"{where}.members"))),
    )


def _pkinit(value: object, where: str) -> Pkinit:
    obj = _object(value, where, PKINIT_FIELDS, PKINIT_OPTIONAL)
    revocation_list = None
    if "revocationList" in obj:
        revocation_list = _text(
            obj["revocationList"], f"{where}.revocationList", pattern=PATH_PATTERN
        )
    return Pkinit(
        realm=_text(obj["realm"], f"{where}.realm", pattern=REALM_PATTERN),
        revocation_list=revocation_list,
    )


def _user(value: object, where: str) -> User:
    obj = _object(value, where, USER_FIELDS, USER_OPTIONAL)
    name = _text(obj["name"], f"{where}.name", pattern=NAME_PATTERN)
    certificate_file = None
    if "certificateFile" in obj:
        certificate_file = _text(
            obj["certificateFile"], f"{where}.certificateFile", pattern=PATH_PATTERN
        )
    ip_phone = None
    if "ipPhone" in obj:
        ip_phone = _text(obj["ipPhone"], f"{where}.ipPhone", pattern=EXTENSION_PATTERN)
    telephone_number = None
    if "telephoneNumber" in obj:
        telephone_number = _text(
            obj["telephoneNumber"], f"{where}.telephoneNumber", pattern=E164_PATTERN
        )
    return User(
        name=name,
        display_name=_text(obj["displayName"], f"{where}.displayName"),
        mail=_text(obj["mail"], f"{where}.mail", pattern=MAIL_PATTERN),
        uid_number=_integer(obj["uidNumber"], f"{where}.uidNumber", ID_MIN, ID_MAX),
        gid_number=_integer(obj["gidNumber"], f"{where}.gidNumber", ID_MIN, ID_MAX),
        login_shell=_text(
            obj["loginShell"], f"{where}.loginShell", pattern=SHELL_PATTERN
        ),
        unix_home=_text(obj["unixHome"], f"{where}.unixHome", pattern=SHELL_PATTERN),
        groups=tuple(sorted(_names(obj["groups"], f"{where}.groups"))),
        disabled=_boolean(obj["disabled"], f"{where}.disabled"),
        certificate_file=certificate_file,
        ip_phone=ip_phone,
        telephone_number=telephone_number,
    )


def _check_users_ou(users_ou: str, base_dn: str) -> None:
    """usersOu must be one or more OU= components directly under the base DN."""
    pattern = re.compile(
        OU_RDN_PATTERN.pattern + "," + re.escape(base_dn), re.IGNORECASE
    )
    if pattern.fullmatch(users_ou) is None:
        raise ConfigError(f"usersOu {users_ou!r} is not an OU under baseDn {base_dn!r}")


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _object(
    value: object,
    where: str,
    fields: frozenset[str],
    optional: frozenset[str] = frozenset(),
) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be an object")
    keys = set(value)
    missing = sorted(fields - keys)
    if missing:
        raise ConfigError(f"{where} is missing {', '.join(missing)}")
    unknown = sorted(keys - fields - optional)
    if unknown:
        raise ConfigError(f"{where} has unknown field {', '.join(unknown)}")
    return value


def _list(value: object, where: str) -> list[object]:
    if not isinstance(value, list):
        raise ConfigError(f"{where} must be a list")
    return value


def _names(value: object, where: str) -> list[str]:
    names = [
        _text(item, f"{where}[{index}]", pattern=NAME_PATTERN)
        for index, item in enumerate(_list(value, where))
    ]
    _unique(names, where)
    return names


def _text(value: object, where: str, *, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{where} must be a string")
    if not value:
        raise ConfigError(f"{where} must not be empty")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ConfigError(f"{where} contains a control character")
    if pattern is not None and pattern.fullmatch(value) is None:
        raise ConfigError(f"{where} is not valid: {value!r}")
    return value


def _integer(value: object, where: str, low: int, high: int) -> int:
    # bool is a subclass of int, and JSON true is not a number here.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where} must be an integer")
    if not low <= value <= high:
        raise ConfigError(f"{where} must be between {low} and {high}")
    return value


def _boolean(value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be true or false")
    return value


def _unique(values: Iterable[object], what: str) -> None:
    seen: set[object] = set()
    for value in values:
        if value in seen:
            raise ConfigError(f"duplicate {what} {value!r}")
        seen.add(value)
