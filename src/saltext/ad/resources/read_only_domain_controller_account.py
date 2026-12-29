"""Pre-stage a read-only domain controller account."""

import re

RESOURCE = "ADReadOnlyDomainControllerAccount"
KEYS = ("domain_controller_account_name", "domain_name")
ABSENT = False
REQUIRED = ("site_name", "credential")
SECRETS = ("credential",)
EXAMPLE = {
    "domain_controller_account_name": "BRANCH01",
    "domain_name": "example.test",
    "site_name": "East",
    "credential": "ad:admin",
}
FIELDS = {
    "domain_controller_account_name": "str",
    "domain_name": "str",
    "credential": "str",
    "site_name": "str",
    "is_global_catalog": "bool",
    "install_dns": "bool",
    "delegated_administrator_account_name": "str",
    "allow_password_replication_account_name": "list",
    "deny_password_replication_account_name": "list",
    "allow_policy_replacement": "bool",
}


def _dns(name):
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or labels[-1].isdigit()
        or not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", x)
            for x in labels
        )
    ):
        raise ValueError("Expected a DNS domain name")


def validate(settings, ensure):
    name = settings["domain_controller_account_name"]
    if (
        not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,13}[a-zA-Z0-9])?", name)
        or name.isdigit()
    ):
        raise ValueError("Expected a computer name of up to 15 characters")
    _dns(settings["domain_name"])
    allow = "allow_password_replication_account_name"
    deny = "deny_password_replication_account_name"
    delegate = "delegated_administrator_account_name"
    if allow in settings or deny in settings:
        if not settings.get("allow_policy_replacement"):
            raise ValueError("Explicit policy replacement approval required")
        if {v.casefold() for v in settings.get(allow, [])}.intersection(
            v.casefold() for v in settings.get(deny, [])
        ):
            raise ValueError("Conflicting password replication lists")
    principals = settings.get(allow, []) + settings.get(deny, [])
    if delegate in settings:
        parts = settings[delegate].split("\\")
        if len(parts) > 2 or not all(parts):
            raise ValueError("Invalid delegated account")
        principals.extend(parts)
    if any(
        re.search(r'[\\/*?"<>:;|,=+\[\]()]', v) or v != v.strip() for v in principals
    ):
        raise ValueError("Use plain domain-local sAMAccountName values")
