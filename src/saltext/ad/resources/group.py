"""Manage a group selected by sAMAccountName."""

import re

RESOURCE = "ADGroup"
EXAMPLE = {"group_name": "ops"}
FIELDS = {
    "group_name": "str",
    "common_name": "str",
    "group_scope": ("DomainLocal", "Global", "Universal"),
    "category": ("Security", "Distribution"),
    "path": "str",
    "description": "text",
    "display_name": "text",
    "managed_by": "text",
    "notes": "text",
    "admin_description": "text",
    "members": "list",
    "members_to_include": "list",
    "members_to_exclude": "list",
    "membership_attribute": (
        "SamAccountName",
        "DistinguishedName",
        "ObjectGUID",
        "SID",
    ),
    "domain_controller": "str",
    "restore_from_recycle_bin": "bool",
    "credential": "str",
}
KEYS = ("group_name",)
READ = ("domain_controller", "membership_attribute")
SECRETS = ("credential",)
ABSENT = True


def validate(settings, ensure):
    """Reject conflicting or case-insensitively duplicated member selectors."""
    if "members" in settings and (
        "members_to_include" in settings or "members_to_exclude" in settings
    ):
        raise ValueError("Exact and partial membership cannot be combined")
    attribute = settings.get("membership_attribute", "SamAccountName")
    seen = set()
    for key in ("members", "members_to_include", "members_to_exclude"):
        for member in settings.get(key, []):
            value = member.casefold()
            if attribute == "SID" and not re.fullmatch(
                r"s-1(?:-(?:0|[1-9][0-9]*)){2,16}", value
            ):
                raise ValueError("Expected a canonical SID")
            if attribute == "ObjectGUID" and not re.fullmatch(
                r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value
            ):
                raise ValueError("Expected a canonical GUID")
            if attribute == "DistinguishedName" and not re.search(
                r",dc=[a-z0-9-]+\Z", value
            ):
                raise ValueError("Expected a domain distinguished name")
            if attribute == "SamAccountName" and (
                value.count("\\") > 1
                or not all(part.strip() for part in value.split("\\"))
            ):
                raise ValueError("Expected an account or domain-qualified account")
            if value in seen:
                raise ValueError("Duplicate or conflicting membership")
            seen.add(value)
