"""The planner over an in-memory directory: what is missing, what differs, and convergence.

No DC and no Samba. `apply_to_model` mirrors what directory.Applier does to a DC, so the
tests can run the plan, apply it, and check that a second plan is empty.
"""

from __future__ import annotations

import unittest
from collections.abc import Container
from dataclasses import replace
from typing import Any

from samba_dc.config import Config, ConfigError, parse_config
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
from samba_dc.plan import plan

BASE = "DC=ad,DC=example,DC=com"
OU = "OU=Staff,DC=ad,DC=example,DC=com"


def new_dict(change: Change) -> dict[str, Any]:
    """The attributes of a "create" change, which Change.new types as object."""
    value = change.new
    assert isinstance(value, dict), value
    return value


def new_items(change: Change) -> Container[Any]:
    """The value of a change that adds a login or a list of logins."""
    value = change.new
    assert isinstance(value, Container), value
    return value


# Change attribute name (as in the record) to the LiveUser field it writes.
USER_FIELDS = {
    "displayName": "display_name",
    "gecos": "gecos",
    "gidNumber": "gid_number",
    "ipPhone": "ip_phone",
    "loginShell": "login_shell",
    "telephoneNumber": "telephone_number",
    "mail": "mail",
    "uidNumber": "uid_number",
    "unixHomeDirectory": "unix_home",
    "userPrincipalName": "upn",
}


def declaration() -> dict[str, Any]:
    return {
        "schema": 1,
        "baseDn": BASE,
        "usersOu": OU,
        "groups": [
            {
                "name": "admins",
                "description": "Full sudo",
                "gidNumber": 10001,
                "members": ["alice"],
            },
            {
                "name": "staff",
                "description": "All staff",
                "gidNumber": 10002,
                "members": ["alice", "bob"],
            },
        ],
        "users": [
            {
                "name": "alice",
                "displayName": "Alice Example",
                "mail": "alice@example.com",
                "uidNumber": 10001,
                "gidNumber": 10002,
                "loginShell": "/bin/bash",
                "unixHome": "/home/alice",
                "groups": ["admins", "staff"],
                "disabled": False,
            },
            {
                "name": "bob",
                "displayName": "Bob Example",
                "mail": "bob@example.com",
                "uidNumber": 10003,
                "gidNumber": 10002,
                "loginShell": "/bin/bash",
                "unixHome": "/home/bob",
                "groups": ["staff"],
                "disabled": False,
            },
            {
                "name": "carol",
                "displayName": "Carol Example",
                "mail": "carol@example.com",
                "uidNumber": 10004,
                "gidNumber": 10002,
                "loginShell": "/bin/bash",
                "unixHome": "/home/carol",
                "groups": [],
                "disabled": True,
            },
        ],
    }


def config() -> Config:
    return parse_config(declaration())


def user_dn(directory: Directory, cfg: Config, login: str) -> str:
    user = directory.users.get(login)
    return user.dn if user is not None else cfg.user_dn(login)


def apply_to_model(directory: Directory, cfg: Config, change: Change) -> None:
    """Make `change` in the in-memory directory, the way directory.Applier does on a DC."""
    new: Any = change.new
    if change.action == "create":
        if change.kind == "ou":
            directory.ous = directory.ous | {norm_dn(change.dn)}
        elif change.kind == "user":
            uac = UF_NORMAL_ACCOUNT | (UF_ACCOUNTDISABLE if new["disabled"] else 0)
            if new.get("smartCardRequired"):
                uac |= UF_SMARTCARD_REQUIRED
            directory.users[change.name] = LiveUser(
                name=change.name,
                dn=change.dn,
                user_account_control=uac,
                alt_security_identities=tuple(new.get("altSecurityIdentities", ())),
                display_name=new["displayName"],
                gecos=new["gecos"],
                mail=new["mail"],
                uid_number=new["uidNumber"],
                gid_number=new["gidNumber"],
                login_shell=new["loginShell"],
                unix_home=new["unixHomeDirectory"],
                ip_phone=new.get("ipPhone"),
                telephone_number=new.get("telephoneNumber"),
                # newuser's own UPN, which a declared suffix then replaces.
                upn=new.get("userPrincipalName", f"{change.name}@ad.example.com"),
            )
        elif change.kind == "group":
            directory.groups[change.name] = LiveGroup(
                name=change.name,
                dn=change.dn,
                description=new["description"],
                gid_number=new["gidNumber"],
            )
    elif change.action == "set":
        if change.kind == "user":
            user = directory.users[change.name]
            if change.attribute == "disabled":
                uac = user.user_account_control
                uac = uac | UF_ACCOUNTDISABLE if new else uac & ~UF_ACCOUNTDISABLE
                directory.users[change.name] = replace(user, user_account_control=uac)
            elif change.attribute == "smartCardRequired":
                uac = user.user_account_control
                uac = (
                    uac | UF_SMARTCARD_REQUIRED if new else uac & ~UF_SMARTCARD_REQUIRED
                )
                directory.users[change.name] = replace(user, user_account_control=uac)
            elif change.attribute == "altSecurityIdentities":
                directory.users[change.name] = replace(
                    user, alt_security_identities=tuple(new)
                )
            else:
                field = USER_FIELDS[str(change.attribute)]
                directory.users[change.name] = replace(user, **{field: new})
        else:
            group = directory.groups[change.name]
            if change.attribute == "memberUid":
                directory.groups[change.name] = replace(
                    group, member_uids=tuple(sorted(new))
                )
            elif change.attribute == "description":
                directory.groups[change.name] = replace(group, description=new)
            elif change.attribute == "gidNumber":
                directory.groups[change.name] = replace(group, gid_number=new)
    elif change.action == "add" and change.kind == "partitions":
        directory.upn_suffixes = directory.upn_suffixes | frozenset(new)
    elif change.action == "add":
        group = directory.groups[change.name]
        added = frozenset(norm_dn(user_dn(directory, cfg, login)) for login in new)
        directory.groups[change.name] = replace(
            group, member_dns=group.member_dns | added
        )


def converge(directory: Directory, cfg: Config) -> list[Change]:
    """Plan, apply every change in order, and return what was applied."""
    changes = plan(cfg, directory)
    for change in changes:
        apply_to_model(directory, cfg, change)
    return changes


def shape(changes: list[Change]) -> list[tuple[str, str, str, str | None]]:
    return [(c.action, c.kind, c.name, c.attribute) for c in changes]


class NormDnTest(unittest.TestCase):
    def test_case_and_spacing_around_commas_do_not_matter(self) -> None:
        self.assertEqual(
            norm_dn("CN=Alice, OU=Staff ,DC=ad"), "cn=alice,ou=staff,dc=ad"
        )


class PhoneTest(unittest.TestCase):
    def test_declared_numbers_are_written_and_changed(self) -> None:
        data = declaration()
        data["users"][0] |= {"ipPhone": "101", "telephoneNumber": "+15555550101"}
        directory = Directory()
        converge(directory, parse_config(data))
        self.assertEqual(directory.users["alice"].ip_phone, "101")
        self.assertEqual(directory.users["alice"].telephone_number, "+15555550101")
        self.assertEqual(plan(parse_config(data), directory), [])
        data["users"][0]["ipPhone"] = "102"
        self.assertEqual(
            shape(plan(parse_config(data), directory)),
            [("set", "user", "alice", "ipPhone")],
        )

    def test_a_number_that_is_not_declared_is_kept(self) -> None:
        directory = Directory()
        converge(directory, config())
        directory.users["bob"] = replace(directory.users["bob"], ip_phone="999")
        self.assertEqual(plan(config(), directory), [])


class EmptyDirectoryTest(unittest.TestCase):
    def test_plans_the_ou_groups_users_then_members_in_order(self) -> None:
        changes = plan(config(), Directory())
        self.assertEqual(
            shape(changes),
            [
                ("create", "ou", OU, None),
                ("create", "group", "admins", None),
                ("create", "group", "staff", None),
                ("create", "user", "alice", None),
                ("create", "user", "bob", None),
                ("create", "user", "carol", None),
                ("add", "group", "admins", "member"),
                ("set", "group", "admins", "memberUid"),
                ("add", "group", "staff", "member"),
                ("set", "group", "staff", "memberUid"),
            ],
        )

    def test_a_create_carries_every_attribute_and_no_password(self) -> None:
        alice = next(
            c
            for c in plan(config(), Directory())
            if c.kind == "user" and c.name == "alice"
        )
        self.assertEqual(alice.dn, f"CN=alice,{OU}")
        self.assertEqual(
            alice.new,
            {
                "disabled": False,
                "displayName": "Alice Example",
                "gecos": "Alice Example",
                "gidNumber": 10002,
                "loginShell": "/bin/bash",
                "mail": "alice@example.com",
                "uidNumber": 10001,
                "unixHomeDirectory": "/home/alice",
            },
        )

    def test_the_disabled_user_is_created_disabled(self) -> None:
        carol = next(
            c
            for c in plan(config(), Directory())
            if c.kind == "user" and c.name == "carol"
        )
        new = carol.new
        assert isinstance(new, dict)
        self.assertIs(new["disabled"], True)

    def test_group_creates_use_the_group_container(self) -> None:
        staff = next(
            c
            for c in plan(config(), Directory())
            if c.kind == "group" and c.name == "staff"
        )
        self.assertEqual(staff.dn, f"CN=staff,CN=Users,{BASE}")
        self.assertEqual(staff.new, {"description": "All staff", "gidNumber": 10002})

    def test_membership_lists_are_sorted_logins(self) -> None:
        changes = plan(config(), Directory())
        staff_add = next(c for c in changes if c.action == "add" and c.name == "staff")
        self.assertEqual(staff_add.new, ["alice", "bob"])
        staff_uid = next(
            c for c in changes if c.attribute == "memberUid" and c.name == "staff"
        )
        self.assertEqual(staff_uid.new, ["alice", "bob"])
        self.assertEqual(staff_uid.old, [])

    def test_a_member_is_added_only_after_its_group_is_created(self) -> None:
        changes = plan(config(), Directory())
        last_group_create = max(
            i
            for i, c in enumerate(changes)
            if c.action == "create" and c.kind == "group"
        )
        first_member_change = min(i for i, c in enumerate(changes) if c.action == "add")
        self.assertLess(last_group_create, first_member_change)


class ConvergenceTest(unittest.TestCase):
    def test_a_second_plan_after_applying_is_empty(self) -> None:
        cfg = config()
        live = Directory()
        self.assertTrue(converge(live, cfg))
        self.assertEqual(plan(cfg, live), [])

    def test_running_twice_writes_nothing_the_second_time(self) -> None:
        cfg = config()
        live = Directory()
        converge(live, cfg)
        self.assertEqual(converge(live, cfg), [])


class DriftTest(unittest.TestCase):
    def converged(self) -> tuple[Config, Directory]:
        cfg = config()
        live = Directory()
        converge(live, cfg)
        return cfg, live

    def test_only_the_differing_attribute_is_written(self) -> None:
        cfg, live = self.converged()
        live.users["alice"] = replace(live.users["alice"], mail="old@example.com")
        changes = plan(cfg, live)
        self.assertEqual(len(changes), 1)
        change = changes[0]
        self.assertEqual(
            (change.action, change.kind, change.name), ("set", "user", "alice")
        )
        self.assertEqual(
            (change.attribute, change.old, change.new),
            ("mail", "old@example.com", "alice@example.com"),
        )
        self.assertEqual(change.dn, f"CN=alice,{OU}")

    def test_a_declared_disabled_user_that_is_enabled_is_disabled(self) -> None:
        cfg, live = self.converged()
        live.users["carol"] = replace(
            live.users["carol"], user_account_control=UF_NORMAL_ACCOUNT
        )
        changes = plan(cfg, live)
        self.assertEqual(shape(changes), [("set", "user", "carol", "disabled")])
        self.assertIs(changes[0].new, True)

    def test_a_declared_enabled_user_that_is_disabled_is_enabled(self) -> None:
        cfg, live = self.converged()
        live.users["alice"] = replace(
            live.users["alice"],
            user_account_control=UF_NORMAL_ACCOUNT | UF_ACCOUNTDISABLE,
        )
        changes = plan(cfg, live)
        self.assertEqual(shape(changes), [("set", "user", "alice", "disabled")])
        self.assertIs(changes[0].new, False)

    def test_a_group_with_the_wrong_description_and_gid(self) -> None:
        cfg, live = self.converged()
        live.groups["staff"] = replace(
            live.groups["staff"], description="old", gid_number=9999
        )
        changes = plan(cfg, live)
        self.assertEqual(
            shape(changes),
            [
                ("set", "group", "staff", "description"),
                ("set", "group", "staff", "gidNumber"),
            ],
        )

    def test_a_user_in_another_container_is_modified_not_moved(self) -> None:
        cfg, live = self.converged()
        elsewhere = f"CN=alice,OU=Old,{BASE}"
        live.users["alice"] = replace(
            live.users["alice"], dn=elsewhere, mail="x@example.com"
        )
        # AD rewrites the group's member value when an object moves, so the groups follow.
        for name in ("admins", "staff"):
            group = live.groups[name]
            moved = frozenset(
                norm_dn(elsewhere) if dn == norm_dn(f"CN=alice,{OU}") else dn
                for dn in group.member_dns
            )
            live.groups[name] = replace(group, member_dns=moved)
        changes = plan(cfg, live)
        self.assertEqual(shape(changes), [("set", "user", "alice", "mail")])
        self.assertEqual(changes[0].dn, elsewhere)

    def test_a_missing_ou_is_created_and_an_existing_one_is_not(self) -> None:
        cfg, live = self.converged()
        self.assertEqual(plan(cfg, live), [])
        live.ous = frozenset()
        self.assertEqual(shape(plan(cfg, live)), [("create", "ou", OU, None)])


class MembershipTest(unittest.TestCase):
    def converged(self) -> tuple[Config, Directory]:
        cfg = config()
        live = Directory()
        converge(live, cfg)
        return cfg, live

    def test_membership_is_add_only(self) -> None:
        cfg, live = self.converged()
        dave_dn = f"CN=dave,{OU}"
        live.users["dave"] = LiveUser(name="dave", dn=dave_dn)
        staff = live.groups["staff"]
        live.groups["staff"] = replace(
            staff,
            member_dns=staff.member_dns | {norm_dn(dave_dn)},
            member_uids=("alice", "bob", "dave"),
        )
        # dave is not in the declaration, and he is kept: nothing is removed or re-added.
        self.assertEqual(plan(cfg, live), [])

    def test_memberuid_names_a_kept_member_the_declaration_does_not(self) -> None:
        cfg, live = self.converged()
        dave_dn = f"CN=dave,{OU}"
        live.users["dave"] = LiveUser(name="dave", dn=dave_dn)
        staff = live.groups["staff"]
        live.groups["staff"] = replace(
            staff, member_dns=staff.member_dns | {norm_dn(dave_dn)}
        )
        changes = plan(cfg, live)
        self.assertEqual(shape(changes), [("set", "group", "staff", "memberUid")])
        self.assertEqual(changes[0].new, ["alice", "bob", "dave"])

    def test_memberuid_drops_a_login_that_is_not_a_member(self) -> None:
        cfg, live = self.converged()
        admins = live.groups["admins"]
        live.groups["admins"] = replace(admins, member_uids=("alice", "eve"))
        changes = plan(cfg, live)
        self.assertEqual(shape(changes), [("set", "group", "admins", "memberUid")])
        self.assertEqual(changes[0].new, ["alice"])
        self.assertEqual(changes[0].old, ["alice", "eve"])

    def test_a_member_is_recognised_at_its_real_dn(self) -> None:
        cfg, live = self.converged()
        elsewhere = f"CN=bob,OU=Old,{BASE}"
        live.users["bob"] = replace(live.users["bob"], dn=elsewhere)
        staff = live.groups["staff"]
        live.groups["staff"] = replace(
            staff, member_dns=frozenset({norm_dn(elsewhere)}), member_uids=("bob",)
        )
        changes = plan(cfg, live)
        add = next(c for c in changes if c.action == "add")
        # bob is already a member at his real DN, so only alice is missing.
        self.assertEqual(add.new, ["alice"])
        self.assertEqual(add.dn, live.groups["staff"].dn)

    def test_a_group_missing_from_the_directory_is_planned_with_its_members(
        self,
    ) -> None:
        cfg, live = self.converged()
        del live.groups["admins"]
        changes = plan(cfg, live)
        self.assertEqual(
            shape(changes),
            [
                ("create", "group", "admins", None),
                ("add", "group", "admins", "member"),
                ("set", "group", "admins", "memberUid"),
            ],
        )


def pkinit_declaration() -> dict[str, Any]:
    """The declaration with PKINIT on: every user names a certificate file."""
    data = declaration()
    data["pkinit"] = {"realm": "AD.EXAMPLE.COM"}
    for user in data["users"]:
        user["certificateFile"] = f"/run/secrets/{user['name']}.pem"
    return data


def mapping_for(login: str) -> str:
    return f"X509:<I>DC=com,DC=example,CN=Root<SR>{len(login):02X}0A"


def all_mappings() -> dict[str, str]:
    return {login: mapping_for(login) for login in ("alice", "bob", "carol")}


class CertificateChangeTest(unittest.TestCase):
    def converged(
        self, data: dict[str, Any], mappings: dict[str, str]
    ) -> tuple[Config, Directory]:
        cfg = parse_config(data)
        live = Directory()
        for change in plan(cfg, live, mappings):
            apply_to_model(live, cfg, change)
        return cfg, live

    def test_a_certified_user_is_created_with_the_flag_and_its_mapping(self) -> None:
        cfg = parse_config(pkinit_declaration())
        changes = plan(cfg, Directory(), all_mappings())
        create = next(c for c in changes if c.action == "create" and c.name == "alice")
        self.assertIs(new_dict(create)["smartCardRequired"], True)
        self.assertEqual(
            new_dict(create)["altSecurityIdentities"], [mapping_for("alice")]
        )

    def test_a_second_plan_after_applying_is_empty(self) -> None:
        cfg, live = self.converged(pkinit_declaration(), all_mappings())
        self.assertEqual(plan(cfg, live, all_mappings()), [])

    def test_an_existing_user_gets_the_flag_and_the_mapping_as_set_changes(
        self,
    ) -> None:
        cfg, live = self.converged(pkinit_declaration(), all_mappings())
        live.users["alice"] = replace(
            live.users["alice"],
            user_account_control=UF_NORMAL_ACCOUNT,
            alt_security_identities=(),
        )
        changes = plan(cfg, live, all_mappings())
        self.assertEqual(
            shape(changes),
            [
                ("set", "user", "alice", "altSecurityIdentities"),
                ("set", "user", "alice", "smartCardRequired"),
            ],
        )
        self.assertEqual(changes[0].new, [mapping_for("alice")])

    def test_a_mapping_that_differs_is_replaced_whole(self) -> None:
        cfg, live = self.converged(pkinit_declaration(), all_mappings())
        live.users["alice"] = replace(
            live.users["alice"],
            alt_security_identities=("X509:<I>CN=Old<SR>01", mapping_for("alice")),
        )
        changes = plan(cfg, live, all_mappings())
        self.assertEqual(
            shape(changes), [("set", "user", "alice", "altSecurityIdentities")]
        )
        self.assertEqual(changes[0].new, [mapping_for("alice")])

    def test_a_refused_existing_user_keeps_its_flag_and_mapping(self) -> None:
        cfg, live = self.converged(pkinit_declaration(), all_mappings())
        without_bob = {k: v for k, v in all_mappings().items() if k != "bob"}
        live.users["bob"] = replace(live.users["bob"], alt_security_identities=())
        changes = plan(cfg, live, without_bob)
        touched = {c.attribute for c in changes if c.name == "bob"}
        self.assertNotIn("altSecurityIdentities", touched)
        self.assertNotIn("smartCardRequired", touched)

    def test_a_refused_user_still_has_a_disable_applied(self) -> None:
        data = pkinit_declaration()
        data["users"][1]["disabled"] = True  # bob
        cfg, live = self.converged(pkinit_declaration(), all_mappings())
        cfg = parse_config(data)
        without_bob = {k: v for k, v in all_mappings().items() if k != "bob"}
        changes = plan(cfg, live, without_bob)
        self.assertIn(("set", "user", "bob", "disabled"), shape(changes))

    def test_a_refused_new_user_is_not_created_or_added_to_a_group(self) -> None:
        cfg = parse_config(pkinit_declaration())
        without_alice = {k: v for k, v in all_mappings().items() if k != "alice"}
        changes = plan(cfg, Directory(), without_alice)
        self.assertFalse(
            any(c.kind == "user" and c.name == "alice" for c in changes),
            "a refused new user must not be created",
        )
        for change in changes:
            if change.action == "add":
                self.assertNotIn("alice", new_items(change))
            if change.attribute == "memberUid":
                self.assertNotIn("alice", new_items(change))

    def test_pkinit_off_plans_no_certificate_entries(self) -> None:
        cfg = parse_config(declaration())
        changes = plan(cfg, Directory())
        for change in changes:
            self.assertNotIn(
                change.attribute, ("smartCardRequired", "altSecurityIdentities")
            )
            if change.action == "create" and change.kind == "user":
                self.assertNotIn("smartCardRequired", new_dict(change))
                self.assertNotIn("altSecurityIdentities", new_dict(change))


class UpnSuffixTest(unittest.TestCase):
    def suffixed(self) -> Config:
        data = declaration()
        data["upnSuffix"] = "example.com"
        return parse_config(data)

    def test_without_a_suffix_no_upn_is_planned(self) -> None:
        changes = plan(config(), Directory())
        self.assertFalse([c for c in changes if c.kind == "partitions"])
        for change in changes:
            if change.action == "create" and change.kind == "user":
                self.assertNotIn("userPrincipalName", new_dict(change))

    def test_the_suffix_is_added_to_the_forest_before_any_user(self) -> None:
        changes = plan(self.suffixed(), Directory())
        kinds = [c.kind for c in changes]
        self.assertEqual(kinds.index("partitions"), 1)
        self.assertLess(kinds.index("partitions"), kinds.index("user"))
        add = changes[1]
        self.assertEqual(add.action, "add")
        self.assertEqual(add.attribute, "uPNSuffixes")
        self.assertEqual(add.dn, f"CN=Partitions,CN=Configuration,{BASE}")
        self.assertEqual(add.new, ["example.com"])

    def test_a_new_user_is_created_with_the_suffixed_upn(self) -> None:
        creates = {
            c.name: new_dict(c)
            for c in plan(self.suffixed(), Directory())
            if c.action == "create" and c.kind == "user"
        }
        self.assertEqual(creates["alice"]["userPrincipalName"], "alice@example.com")

    def test_an_existing_user_gets_the_upn_as_a_set(self) -> None:
        directory = Directory()
        converge(directory, config())
        self.assertEqual(directory.users["alice"].upn, "alice@ad.example.com")
        changes = plan(self.suffixed(), directory)
        sets = [
            c
            for c in changes
            if c.action == "set" and c.attribute == "userPrincipalName"
        ]
        self.assertEqual(
            sorted((c.name, c.old, c.new) for c in sets),
            [
                ("alice", "alice@ad.example.com", "alice@example.com"),
                ("bob", "bob@ad.example.com", "bob@example.com"),
                ("carol", "carol@ad.example.com", "carol@example.com"),
            ],
        )

    def test_a_suffix_already_listed_is_not_added_again(self) -> None:
        directory = Directory(upn_suffixes=frozenset({"example.com", "other.org"}))
        changes = plan(self.suffixed(), directory)
        self.assertFalse([c for c in changes if c.kind == "partitions"])

    def test_a_second_plan_after_applying_is_empty(self) -> None:
        cfg = self.suffixed()
        directory = Directory()
        converge(directory, cfg)
        self.assertEqual(plan(cfg, directory), [])

    def test_a_suffix_must_be_a_lower_case_dns_name(self) -> None:
        for bad in ["Example.com", "example", "-x.com", "a b.com", "x.com."]:
            data = declaration()
            data["upnSuffix"] = bad
            with self.assertRaisesRegex(ConfigError, "upnSuffix"):
                parse_config(data)


if __name__ == "__main__":
    unittest.main()
