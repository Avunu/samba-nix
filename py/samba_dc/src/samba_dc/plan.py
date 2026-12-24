"""Plan the changes that bring the live directory to the declared one.

Pure: it reads a Config and a Directory and returns Changes, and writes nothing. The
applier runs the list in order: the OU and the forest's UPN suffix, then group attributes and creates, then user
attributes and creates, then group members, then memberUid. A member refers to a user
that an earlier create in the same list makes, so the order is load-bearing.

Membership is add-only. Pruning is off, so a member that the declaration does
not list is kept. memberUid mirrors the logins of every user who is a member, kept ones
included, so it can name a login the declaration does not.

Running the plan again after the changes are applied gives an empty list.
"""

from __future__ import annotations

from collections.abc import Mapping

from samba_dc.config import Config, Group, User
from samba_dc.model import Change, Directory, norm_dn


def plan(
    config: Config, live: Directory, mappings: Mapping[str, str] | None = None
) -> list[Change]:
    """Every change that is still missing from `live`, in the order it must be applied.

    `mappings` is the altSecurityIdentities value for each user whose smart-card certificate
    passed (certificate.read_all). A user who names a certificate but is not in `mappings` had it
    refused, so nothing about that user's certificate, mapping or flag is written. A refused user
    who does not exist yet is not created and is not added to a group. Every other change still
    applies, so refusing one certificate never blocks a change to another account.
    """
    mappings = mappings or {}
    refused = _refused_new_users(config, live, mappings)
    changes: list[Change] = []
    changes.extend(_plan_ou(config, live))
    changes.extend(_plan_upn_suffix(config, live))
    for group in config.groups:
        changes.extend(_plan_group(config, live, group))
    for user in config.users:
        if user.name not in refused:
            changes.extend(_plan_user(config, live, user, mappings))
    for group in config.groups:
        changes.extend(_plan_members(config, live, group, refused))
    return changes


def _refused_new_users(
    config: Config, live: Directory, mappings: Mapping[str, str]
) -> frozenset[str]:
    """Users that name a certificate which was refused, and that do not exist yet."""
    return frozenset(
        user.name
        for user in config.users
        if user.certificate_file is not None
        and user.name not in mappings
        and user.name not in live.users
    )


def _plan_ou(config: Config, live: Directory) -> list[Change]:
    if norm_dn(config.users_ou) in live.ous:
        return []
    return [Change("create", "ou", config.users_ou, config.users_ou)]


def _plan_upn_suffix(config: Config, live: Directory) -> list[Change]:
    """The declared UPN suffix, added to the forest's list. Add-only: another is kept."""
    suffix = config.upn_suffix
    if suffix is None or suffix in live.upn_suffixes:
        return []
    dn = config.partitions_dn()
    return [Change("add", "partitions", dn, dn, attribute="uPNSuffixes", new=[suffix])]


def _plan_group(config: Config, live: Directory, group: Group) -> list[Change]:
    wanted: dict[str, object] = {
        "description": group.description,
        "gidNumber": group.gid_number,
    }
    current = live.groups.get(group.name)
    if current is None:
        return [
            Change(
                "create",
                "group",
                group.name,
                config.group_dn(group.name),
                new=wanted,
            )
        ]
    actual: dict[str, object] = {
        "description": current.description,
        "gidNumber": current.gid_number,
    }
    return _attribute_changes("group", group.name, current.dn, wanted, actual)


def _plan_user(
    config: Config, live: Directory, user: User, mappings: Mapping[str, str]
) -> list[Change]:
    # gecos is the display name. The contract has no separate field for it.
    wanted: dict[str, object] = {
        "disabled": user.disabled,
        "displayName": user.display_name,
        "gecos": user.display_name,
        "gidNumber": user.gid_number,
        "loginShell": user.login_shell,
        "mail": user.mail,
        "uidNumber": user.uid_number,
        "unixHomeDirectory": user.unix_home,
    }
    # A number that is not declared is not looked at: one set by hand is kept.
    if user.ip_phone is not None:
        wanted["ipPhone"] = user.ip_phone
    if user.telephone_number is not None:
        wanted["telephoneNumber"] = user.telephone_number
    upn = config.upn(user.name)
    if upn is not None:
        wanted["userPrincipalName"] = upn
    # A user with an accepted certificate logs on with it alone: the flag, and one mapping
    # that replaces whatever altSecurityIdentities held.
    certified = user.name in mappings
    if certified:
        wanted["altSecurityIdentities"] = [mappings[user.name]]
        wanted["smartCardRequired"] = True
    current = live.users.get(user.name)
    if current is None:
        return [
            Change(
                "create",
                "user",
                user.name,
                config.user_dn(user.name),
                new=wanted,
            )
        ]
    actual: dict[str, object] = {
        "disabled": current.disabled,
        "displayName": current.display_name,
        "gecos": current.gecos,
        "gidNumber": current.gid_number,
        "loginShell": current.login_shell,
        "mail": current.mail,
        "uidNumber": current.uid_number,
        "unixHomeDirectory": current.unix_home,
    }
    if user.ip_phone is not None:
        actual["ipPhone"] = current.ip_phone
    if user.telephone_number is not None:
        actual["telephoneNumber"] = current.telephone_number
    if upn is not None:
        actual["userPrincipalName"] = current.upn
    if certified:
        actual["altSecurityIdentities"] = sorted(current.alt_security_identities)
        actual["smartCardRequired"] = current.smart_card_required
    return _attribute_changes("user", user.name, current.dn, wanted, actual)


def _plan_members(
    config: Config, live: Directory, group: Group, refused: frozenset[str]
) -> list[Change]:
    logins = frozenset(
        login for login in config.member_logins(group) if login not in refused
    )
    current = live.groups.get(group.name)
    if current is None:
        group_dn = config.group_dn(group.name)
        member_dns: frozenset[str] = frozenset()
        member_uids: tuple[str, ...] = ()
    else:
        group_dn = current.dn
        member_dns = current.member_dns
        member_uids = current.member_uids

    changes: list[Change] = []
    missing = sorted(
        login for login in logins if _member_dn(config, live, login) not in member_dns
    )
    if missing:
        changes.append(
            Change(
                "add", "group", group.name, group_dn, attribute="member", new=missing
            )
        )

    users_by_dn = live.users_by_dn()
    present = {users_by_dn[dn].name for dn in member_dns if dn in users_by_dn}
    wanted_uids = tuple(sorted(present | logins))
    if wanted_uids != tuple(sorted(member_uids)):
        changes.append(
            Change(
                "set",
                "group",
                group.name,
                group_dn,
                attribute="memberUid",
                old=sorted(member_uids),
                new=list(wanted_uids),
            )
        )
    return changes


def _member_dn(config: Config, live: Directory, login: str) -> str:
    """The normalised DN a login has, or will have once it is created."""
    user = live.users.get(login)
    return norm_dn(user.dn if user is not None else config.user_dn(login))


def _attribute_changes(
    kind: str,
    name: str,
    dn: str,
    wanted: dict[str, object],
    actual: dict[str, object],
) -> list[Change]:
    """One "set" per attribute that differs. Attributes that match are not written."""
    return [
        Change(
            "set", kind, name, dn, attribute=attr, old=actual[attr], new=wanted[attr]
        )
        for attr in sorted(wanted)
        if actual[attr] != wanted[attr]
    ]
