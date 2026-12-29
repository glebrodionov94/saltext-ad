"""Local additional domain controller promotion and reconciliation."""

import re

RESOURCE = "ADDomainController"
KEYS = ("domain_name",)
ABSENT = False
READ = ("use_existing_account",)
REQUIRED = SECRETS = ("credential", "safe_mode_administrator_password")
ROLES = {
    "DomainNamingMaster",
    "SchemaMaster",
    "PDCEmulator",
    "RIDMaster",
    "InfrastructureMaster",
}
EXAMPLE = {
    "domain_name": "example.test",
    "credential": "ad:admin",
    "safe_mode_administrator_password": "ad:dsrm",
    "allow_deployment": True,
}
FIELDS = {
    "database_path": "str",
    "log_path": "str",
    "sysvol_path": "str",
    "domain_name": "str",
    "credential": "str",
    "site_name": "str",
    "is_global_catalog": "bool",
    "install_dns": "bool",
    "delegated_administrator_account_name": "str",
    "allow_password_replication_account_name": "list",
    "deny_password_replication_account_name": "list",
    "allow_policy_replacement": "bool",
    "safe_mode_administrator_password": "str",
    "installation_media_path": "str",
    "read_only_replica": "bool",
    "use_existing_account": "bool",
    "flexible_single_master_operation_role": "list",
    "allow_deployment": "bool",
    "suppress_reboot": "bool",
    "allow_role_transfer": "bool",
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
    readonly = settings.get("read_only_replica")
    staged = settings.get("use_existing_account")
    if readonly and "site_name" not in settings:
        raise ValueError("An RODC requires site_name")
    if not readonly and {delegate, allow, deny} & settings.keys():
        raise ValueError("Delegation and password policy require read_only_replica")
    if (
        staged
        and {"read_only_replica", "site_name", "install_dns", "is_global_catalog"}
        & settings.keys()
    ):
        raise ValueError("Staged account supplies replica settings")
    roles = settings.get("flexible_single_master_operation_role", [])
    if roles and (
        readonly
        or staged
        or not settings.get("allow_role_transfer")
        or set(roles) - ROLES
    ):
        raise ValueError("Expected approved FSMO transfers to a writable DC")
