"""Local forest or domain deployment."""

import re

RESOURCE = "ADDomain"
KEYS = ("domain_name",)
READ = ("parent_domain_name", "domain_type")
ABSENT = False
REQUIRED = ("safe_mode_administrator_password",)
SECRETS = (
    "credential",
    "safe_mode_administrator_password",
    "dns_delegation_credential",
)
MODES = ("Win2008", "Win2008R2", "Win2012", "Win2012R2", "WinThreshold", "Win2025")
FIELDS = {
    "domain_name": "str",
    "credential": "str",
    "safe_mode_administrator_password": "str",
    "dns_delegation_credential": "str",
    "allow_deployment": "bool",
    "suppress_reboot": "bool",
    "domain_net_bios_name": "str",
    "parent_domain_name": "str",
    "domain_type": ("ChildDomain", "TreeDomain"),
    "forest_mode": MODES,
    "domain_mode": MODES,
    "database_path": "str",
    "log_path": "str",
    "sysvol_path": "str",
}
EXAMPLE = {
    "domain_name": "example.test",
    "credential": "ad:admin",
    "safe_mode_administrator_password": "ad:dsrm",
    "allow_deployment": True,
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
    name = settings["domain_name"]
    parent = settings.get("parent_domain_name")
    if parent:
        _dns(parent)
        if "forest_mode" in settings or (
            ensure == "present" and "credential" not in settings
        ):
            raise ValueError(
                "Existing forest requires credential and excludes forest_mode"
            )
        if settings.get("domain_type", "ChildDomain") == "ChildDomain":
            if "." in name:
                raise ValueError("Child domain requires one label")
            name += "." + parent
    elif "domain_type" in settings:
        raise ValueError("domain_type requires parent_domain_name")
    _dns(name)
    if len(settings.get("domain_net_bios_name", "")) > 15:
        raise ValueError("NetBIOS name too long")
