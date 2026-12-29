"""ADManagedServiceAccount declarative settings."""

import re

RESOURCE = "ADManagedServiceAccount"
EXAMPLE = {"service_account_name": "svc", "account_type": "Group"}
KEYS = ("service_account_name",)
SECRETS = ("credential",)
READ = ("domain_controller", "membership_attribute")
ABSENT = True
REQUIRED = ("account_type",)
FIELDS = {
    "service_account_name": "str",
    "credential": "str",
    "domain_controller": "str",
    "path": "str",
    "account_type": ("Group", "Standalone"),
    "recreate_from_guid": "str",
    "common_name": "str",
    "description": "text",
    "display_name": "text",
    "kerberos_encryption_type": "list",
    "trusted_for_delegation": "bool",
    "managed_password_principals": "list",
    "membership_attribute": (
        "SamAccountName",
        "DistinguishedName",
        "ObjectGUID",
        "ObjectSid",
    ),
    "enabled": "bool",
}


def validate(settings, ensure):
    """Require unambiguous SAM selectors and unordered, unique collections."""
    sam = settings[KEYS[0]]
    if (
        sam != sam.strip()
        or sam.endswith(("$", "."))
        or any(ch in r'"/\[]:;|=,+*?<>' or ord(ch) < 32 for ch in sam)
    ):
        raise ValueError("Expected a bare SAM name without trailing dollar sign")
    for key in ("kerberos_encryption_type", "managed_password_principals"):
        values = settings.get(key, [])
        if len({item.casefold() for item in values}) != len(values):
            raise ValueError("Duplicate account property values")
    if settings.get("account_type") == "Standalone" and (
        "managed_password_principals" in settings or "membership_attribute" in settings
    ):
        raise ValueError("Membership applies to group accounts only")
    if "kerberos_encryption_type" in settings:
        types = set(settings["kerberos_encryption_type"])
        if not types or (types != {"None"} and types - {"RC4", "AES128", "AES256"}):
            raise ValueError("Expected None alone or supported Kerberos flags")
    formats = {
        "SamAccountName": r'[^"/\\\[\]:;|=,+*?<>]+',
        "DistinguishedName": r"[a-z][a-z0-9-]*=.+,.+=.+",
        "ObjectSid": r"S-1-[0-9]+(?:-[0-9]+)+",
        "ObjectGUID": r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",
    }
    if "recreate_from_guid" in settings and not re.fullmatch(
        formats["ObjectGUID"], settings["recreate_from_guid"], re.I
    ):
        raise ValueError("Expected the object GUID of the account to replace")
    pattern = formats[settings.get("membership_attribute", "SamAccountName")]
    for member in settings.get("managed_password_principals", []):
        if not re.fullmatch(pattern, member, re.IGNORECASE):
            raise ValueError("Principal does not match membership_attribute")
