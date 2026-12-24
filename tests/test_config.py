"""Config validation for the declared directory. No DC, no Samba."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from samba_dc.config import ConfigError, load_config, parse_config

BASE = "DC=ad,DC=example,DC=com"
OU = "OU=Staff,DC=ad,DC=example,DC=com"


def declaration() -> dict[str, Any]:
    """A valid declaration: two groups and three users, one disabled."""
    return {
        "schema": 1,
        "baseDn": BASE,
        "usersOu": OU,
        "groups": [
            {
                "name": "staff",
                "description": "All staff",
                "gidNumber": 10002,
                "members": ["alice", "bob"],
            },
            {
                "name": "admins",
                "description": "Full sudo",
                "gidNumber": 10001,
                "members": ["alice"],
            },
        ],
        "users": [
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
                "name": "carol",
                "displayName": "Carol Example",
                "mail": "carol@example.com",
                "uidNumber": 10004,
                "gidNumber": 10002,
                "loginShell": "/run/current-system/sw/bin/nologin",
                "unixHome": "/home/carol",
                "groups": [],
                "disabled": True,
            },
        ],
    }


def mutated(change: Any) -> dict[str, Any]:
    """A copy of the declaration with `change` applied to it."""
    data = copy.deepcopy(declaration())
    change(data)
    return data


class ValidConfigTest(unittest.TestCase):
    def test_sorts_groups_and_users_by_name(self) -> None:
        config = parse_config(declaration())
        self.assertEqual([g.name for g in config.groups], ["admins", "staff"])
        self.assertEqual([u.name for u in config.users], ["alice", "bob", "carol"])

    def test_dns_follow_the_declared_base(self) -> None:
        config = parse_config(declaration())
        self.assertEqual(config.user_dn("alice"), f"CN=alice,{OU}")
        self.assertEqual(config.group_dn("staff"), f"CN=staff,CN=Users,{BASE}")
        self.assertEqual(config.users_container(), "OU=Staff")

    def test_membership_is_the_union_of_both_declarations(self) -> None:
        data = declaration()
        data["groups"][0]["members"] = ["alice"]  # staff no longer lists bob
        config = parse_config(data)
        staff = next(g for g in config.groups if g.name == "staff")
        # bob still declares staff on his own record, so he is a member.
        self.assertEqual(config.member_logins(staff), frozenset({"alice", "bob"}))

    def test_disabled_and_empty_groups_are_kept(self) -> None:
        config = parse_config(declaration())
        carol = next(u for u in config.users if u.name == "carol")
        self.assertTrue(carol.disabled)
        self.assertEqual(carol.groups, ())

    def test_users_ou_may_be_nested(self) -> None:
        data = declaration()
        data["usersOu"] = "OU=Staff,OU=Example,DC=ad,DC=example,DC=com"
        config = parse_config(data)
        self.assertEqual(config.users_container(), "OU=Staff,OU=Example")


class InvalidConfigTest(unittest.TestCase):
    def assertRejected(self, data: object, fragment: str) -> None:
        with self.assertRaises(ConfigError) as raised:
            parse_config(data)
        self.assertIn(fragment, str(raised.exception))

    def test_numbers_are_an_extension_and_e164(self) -> None:
        data = declaration()
        data["users"][0]["ipPhone"] = "+1"
        self.assertRejected(data, "users[0].ipPhone is not valid")
        data = declaration()
        data["users"][0]["telephoneNumber"] = "555 0101"
        self.assertRejected(data, "users[0].telephoneNumber is not valid")

    def test_schema_must_be_one(self) -> None:
        data = declaration()
        data["schema"] = 2
        self.assertRejected(data, "schema must be between 1 and 1")

    def test_boolean_is_not_a_schema_number(self) -> None:
        data = declaration()
        data["schema"] = True
        self.assertRejected(data, "schema must be an integer")

    def test_top_level_must_be_an_object(self) -> None:
        self.assertRejected([], "config must be an object")

    def test_missing_field_is_named(self) -> None:
        data = declaration()
        del data["usersOu"]
        self.assertRejected(data, "config is missing usersOu")

    def test_unknown_field_is_rejected(self) -> None:
        data = declaration()
        data["extra"] = 1
        self.assertRejected(data, "config has unknown field extra")

    def test_unknown_user_field_is_rejected(self) -> None:
        data = declaration()
        data["users"][0]["password"] = "not allowed"
        self.assertRejected(data, "has unknown field password")

    def test_user_name_must_be_a_posix_login(self) -> None:
        data = declaration()
        data["users"][0]["name"] = "Alice"
        self.assertRejected(data, "users[0].name is not valid")

    def test_long_name_is_rejected(self) -> None:
        data = declaration()
        data["groups"][0]["name"] = "a" * 21
        self.assertRejected(data, "groups[0].name is not valid")

    def test_a_login_cannot_end_in_a_dot(self) -> None:
        # Samba 4.25 refuses sAMAccountName ending in '.', which would stop the whole run.
        data = declaration()
        data["users"][0]["name"] = "jo."
        self.assertRejected(data, "users[0].name is not valid")

    def test_duplicate_user_name(self) -> None:
        data = declaration()
        data["users"][1]["name"] = "bob"
        self.assertRejected(data, "duplicate user name 'bob'")

    def test_duplicate_uid_number(self) -> None:
        data = declaration()
        data["users"][1]["uidNumber"] = data["users"][0]["uidNumber"]
        self.assertRejected(data, "duplicate user uidNumber")

    def test_duplicate_group_gid(self) -> None:
        data = declaration()
        data["groups"][1]["gidNumber"] = data["groups"][0]["gidNumber"]
        self.assertRejected(data, "duplicate group gidNumber")

    def test_uid_zero_is_rejected(self) -> None:
        data = declaration()
        data["users"][0]["uidNumber"] = 0
        self.assertRejected(data, "users[0].uidNumber must be between 1")

    def test_uid_must_be_an_integer_not_a_string(self) -> None:
        data = declaration()
        data["users"][0]["uidNumber"] = "10001"
        self.assertRejected(data, "users[0].uidNumber must be an integer")

    def test_gid_above_32_bits_is_rejected(self) -> None:
        data = declaration()
        data["groups"][0]["gidNumber"] = 4294967295
        self.assertRejected(data, "groups[0].gidNumber must be between 1")

    def test_mail_needs_an_at_sign(self) -> None:
        data = declaration()
        data["users"][0]["mail"] = "bob.example.com"
        self.assertRejected(data, "users[0].mail is not valid")

    def test_control_characters_are_rejected(self) -> None:
        data = declaration()
        data["users"][0]["displayName"] = "Bob\nmember: CN=x"
        self.assertRejected(data, "users[0].displayName contains a control character")

    def test_empty_description_is_rejected(self) -> None:
        data = declaration()
        data["groups"][0]["description"] = ""
        self.assertRejected(data, "groups[0].description must not be empty")

    def test_shell_must_be_an_absolute_path(self) -> None:
        data = declaration()
        data["users"][0]["loginShell"] = "bash"
        self.assertRejected(data, "users[0].loginShell is not valid")

    def test_disabled_must_be_a_boolean(self) -> None:
        data = declaration()
        data["users"][0]["disabled"] = "yes"
        self.assertRejected(data, "users[0].disabled must be true or false")

    def test_users_ou_must_be_under_the_base(self) -> None:
        data = declaration()
        data["usersOu"] = "OU=Staff,DC=example,DC=org"
        self.assertRejected(data, "is not an OU under baseDn")

    def test_base_dn_must_be_dc_components(self) -> None:
        data = declaration()
        data["baseDn"] = "ad.example.com"
        self.assertRejected(data, "baseDn is not valid")

    def test_user_in_unknown_group(self) -> None:
        data = declaration()
        data["users"][0]["groups"] = ["nobody"]
        self.assertRejected(data, "user 'bob' is in unknown group 'nobody'")

    def test_group_with_unknown_member(self) -> None:
        data = declaration()
        data["groups"][0]["members"] = ["mallory"]
        self.assertRejected(data, "group 'staff' has unknown member 'mallory'")

    def test_duplicate_member_in_one_list(self) -> None:
        data = declaration()
        data["groups"][0]["members"] = ["alice", "alice"]
        self.assertRejected(data, "duplicate groups[0].members 'alice'")

    def test_a_name_cannot_be_a_user_and_a_group(self) -> None:
        data = mutated(
            lambda d: d["groups"].append(
                {"name": "bob", "description": "x", "gidNumber": 10009, "members": []}
            )
        )
        self.assertRejected(data, "'bob' is both a user and a group")

    def test_lists_must_be_lists(self) -> None:
        data = declaration()
        data["users"] = {}
        self.assertRejected(data, "users must be a list")


class LoadConfigTest(unittest.TestCase):
    def write(self, directory: Path, text: str) -> Path:
        path = directory / "directory.json"
        path.write_text(text, encoding="utf-8")
        return path

    def test_loads_a_valid_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(Path(tmp), json.dumps(declaration()))
            self.assertEqual(len(load_config(path).users), 3)

    def test_missing_file(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            self.assertRaises(ConfigError) as raised,
        ):
            load_config(Path(tmp) / "absent.json")
        self.assertIn("cannot read", str(raised.exception))

    def test_invalid_json_names_the_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(Path(tmp), '{\n  "schema": \n')
            with self.assertRaises(ConfigError) as raised:
                load_config(path)
        self.assertIn("line 3", str(raised.exception))

    def test_duplicate_json_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(Path(tmp), '{"schema": 1, "schema": 1}')
            with self.assertRaises(ConfigError) as raised:
                load_config(path)
        self.assertIn("duplicate key 'schema'", str(raised.exception))

    def test_a_file_that_is_not_utf8_is_a_config_error(self) -> None:
        # A plain traceback here would skip the "invalid config" message and the exit status.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "directory.json"
            path.write_bytes(b'{"name": "\xff\xfe"}')
            with self.assertRaises(ConfigError) as raised:
                load_config(path)
        self.assertIn("is not UTF-8", str(raised.exception))

    def test_deep_nesting_is_a_config_error(self) -> None:
        # The C decoder does not always reach the recursion limit, so raise it directly.
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(Path(tmp), json.dumps(declaration()))
            with (
                mock.patch("samba_dc.config.json.loads", side_effect=RecursionError),
                self.assertRaises(ConfigError) as raised,
            ):
                load_config(path)
        self.assertIn("nests too deeply", str(raised.exception))


def with_pkinit(realm: str = "AD.EXAMPLE.COM", **extra: Any) -> dict[str, Any]:
    """The declaration with pkinit on, and a certificate file for every user."""
    data = declaration()
    data["pkinit"] = {"realm": realm, **extra}
    for user in data["users"]:
        user["certificateFile"] = f"/run/secrets/{user['name']}.pem"
    return data


class PkinitConfigTest(unittest.TestCase):
    def test_pkinit_off_leaves_the_config_without_it(self) -> None:
        config = parse_config(declaration())
        self.assertIsNone(config.pkinit)
        self.assertTrue(all(user.certificate_file is None for user in config.users))

    def test_pkinit_on_carries_the_realm_and_each_certificate(self) -> None:
        config = parse_config(with_pkinit(revocationList="/run/secrets/crl.pem"))
        self.assertIsNotNone(config.pkinit)
        assert config.pkinit is not None
        self.assertEqual(config.pkinit.realm, "AD.EXAMPLE.COM")
        self.assertEqual(config.pkinit.revocation_list, "/run/secrets/crl.pem")
        self.assertEqual(
            [user.certificate_file for user in config.users],
            [
                "/run/secrets/alice.pem",
                "/run/secrets/bob.pem",
                "/run/secrets/carol.pem",
            ],
        )

    def test_no_revocation_list_is_none(self) -> None:
        config = parse_config(with_pkinit())
        assert config.pkinit is not None
        self.assertIsNone(config.pkinit.revocation_list)

    def test_a_certificate_without_pkinit_is_rejected(self) -> None:
        def add(data: dict[str, Any]) -> None:
            data["users"][0]["certificateFile"] = "/run/secrets/alice.pem"

        with self.assertRaisesRegex(ConfigError, "pkinit is not set"):
            parse_config(mutated(add))

    def test_pkinit_needs_a_certificate_for_every_user(self) -> None:
        data = with_pkinit()
        del data["users"][1]["certificateFile"]
        with self.assertRaisesRegex(ConfigError, "needs a certificateFile"):
            parse_config(data)

    def test_the_realm_is_required(self) -> None:
        data = with_pkinit()
        del data["pkinit"]["realm"]
        with self.assertRaisesRegex(ConfigError, "pkinit is missing realm"):
            parse_config(data)

    def test_an_unknown_pkinit_field_is_rejected(self) -> None:
        with self.assertRaisesRegex(ConfigError, "unknown field kdcKey"):
            parse_config(with_pkinit(kdcKey="/run/secrets/kdc.key"))

    def test_a_relative_certificate_path_is_rejected(self) -> None:
        data = with_pkinit()
        data["users"][0]["certificateFile"] = "alice.pem"
        with self.assertRaisesRegex(ConfigError, "certificateFile is not valid"):
            parse_config(data)

    def test_a_path_with_a_comma_is_rejected(self) -> None:
        data = with_pkinit(revocationList="/run/secrets/a,b.pem")
        with self.assertRaisesRegex(ConfigError, "revocationList is not valid"):
            parse_config(data)


if __name__ == "__main__":
    unittest.main()
