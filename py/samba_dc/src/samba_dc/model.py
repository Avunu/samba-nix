"""The live directory as the planner sees it, and the changes it plans.

Nothing here imports Samba. The backend (directory.py) reads a DC into a Directory,
and the planner (plan.py) compares that with the declared Config.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

# userAccountControl bits (MS-ADTS). Values, not imports, so this module needs no Samba.
UF_ACCOUNTDISABLE = 0x0002
UF_NORMAL_ACCOUNT = 0x0200
# The account logs on with a smart card only: Kerberos password logon is refused (MS-ADTS).
UF_SMARTCARD_REQUIRED = 0x40000


def norm_dn(dn: str) -> str:
    """Compare DNs without case and without the spaces around each comma."""
    return ",".join(part.strip() for part in dn.split(",")).lower()


@dataclass(frozen=True)
class LiveUser:
    """A user object as it is in the DC. Only the attributes the reconciler manages."""

    name: str
    dn: str
    user_account_control: int = UF_NORMAL_ACCOUNT
    display_name: str | None = None
    mail: str | None = None
    uid_number: int | None = None
    gid_number: int | None = None
    login_shell: str | None = None
    unix_home: str | None = None
    gecos: str | None = None
    # Written only for a user who declares them.
    ip_phone: str | None = None
    telephone_number: str | None = None
    # userPrincipalName. The reconciler writes it only when a UPN suffix is declared.
    upn: str | None = None
    # The X509 mappings in altSecurityIdentities. Only the reconciler writes them.
    alt_security_identities: tuple[str, ...] = ()

    @property
    def disabled(self) -> bool:
        return bool(self.user_account_control & UF_ACCOUNTDISABLE)

    @property
    def smart_card_required(self) -> bool:
        return bool(self.user_account_control & UF_SMARTCARD_REQUIRED)


@dataclass(frozen=True)
class LiveGroup:
    """A group object. `member_dns` are normalised with norm_dn."""

    name: str
    dn: str
    description: str | None = None
    gid_number: int | None = None
    member_dns: frozenset[str] = frozenset()
    member_uids: tuple[str, ...] = ()


@dataclass
class Directory:
    """The live state the planner reads. `ous` holds normalised DNs; the maps are by name."""

    ous: frozenset[str] = frozenset()
    users: dict[str, LiveUser] = field(default_factory=dict)
    groups: dict[str, LiveGroup] = field(default_factory=dict)
    # The forest's alternative UPN suffixes (uPNSuffixes on the Partitions container), lower case.
    upn_suffixes: frozenset[str] = frozenset()

    def users_by_dn(self) -> Mapping[str, LiveUser]:
        """Users keyed by normalised DN, for turning member DNs back into logins."""
        return {norm_dn(user.dn): user for user in self.users.values()}


@dataclass(frozen=True)
class Change:
    """One planned write, or one write made.

    action  "create" (an object), "set" (one attribute), or "add" (group members)
    kind    "ou", "user", "group", or "partitions" (the forest's UPN suffixes)
    name    the login or group name, or the OU's DN for an "ou"
    dn      the object's DN, as it is or will be
    attribute  the LDAP attribute for "set" and "add", otherwise None
    old     the value before, for "set" (None for "create" and "add")
    new     the value written: a dict of attributes for "create", a list of logins for
            "add", otherwise the value
    """

    action: str
    kind: str
    name: str
    dn: str
    attribute: str | None = None
    old: object = None
    new: object = None

    def record(self, *, applied: bool) -> dict[str, object]:
        """The JSON object written for this change. It never holds a password."""
        return {
            "action": self.action,
            "applied": applied,
            "attribute": self.attribute,
            "dn": self.dn,
            "kind": self.kind,
            "name": self.name,
            "new": self.new,
            "old": self.old,
        }
