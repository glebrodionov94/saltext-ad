"""ADComputer declarative settings."""

import re

RESOURCE = "ADComputer"
EXAMPLE = {"computer_name": "node"}
KEYS = ("computer_name",)
SECRETS = ("credential",)
READ = ("domain_controller", "computer_name_format")
ABSENT = True
FIELDS = {
    "computer_name": "str",
    "computer_name_format": (
        "SamAccountName",
        "DistinguishedName",
        "ObjectGUID",
        "SID",
    ),
    "request_file": "str",
    "restore_from_recycle_bin": "bool",
    "credential": "str",
    "domain_controller": "str",
    "path": "str",
    "location": "text",
    "dns_host_name": "text",
    "service_principal_names": "list",
    "user_principal_name": "text",
    "display_name": "text",
    "description": "text",
    "manager": "text",
    "enabled_on_creation": "bool",
}


def validate(settings, ensure):
    """Require unambiguous SAM selectors and unordered, unique collections."""
    sam = settings[KEYS[0]]
    fmt = settings.get("computer_name_format", "SamAccountName")
    if fmt != "SamAccountName":
        patterns = {
            "SID": r"S-1-[0-9]+(?:-[0-9]+)+",
            "ObjectGUID": r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",
            "DistinguishedName": r"CN=.+,.+=.+",
        }
        if not re.fullmatch(patterns[fmt], sam, re.I) or settings.get(
            "restore_from_recycle_bin"
        ):
            raise ValueError("Invalid existing computer selector")
        if fmt == "DistinguishedName" and "path" in settings:
            raise ValueError("Use a stable selector to manage path")
    elif (
        sam != sam.strip()
        or sam.endswith(("$", "."))
        or any(ch in r'"/\[]:;|=,+*?<>' or ord(ch) < 32 for ch in sam)
    ):
        raise ValueError("Expected a bare SAM name without trailing dollar sign")
    for key in ("service_principal_names",):
        values = settings.get(key, [])
        if len({item.casefold() for item in values}) != len(values):
            raise ValueError("Duplicate account property values")
    if "request_file" in settings:
        if (
            fmt != "SamAccountName"
            or "credential" in settings
            or settings.get("restore_from_recycle_bin")
        ):
            raise ValueError(
                "Offline provisioning requires a new SAM and process identity"
            )
        if (
            not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?", sam)
            or sam.isdigit()
        ):
            raise ValueError("Expected a DNS-compatible NetBIOS machine name")
        path = settings["request_file"]
        parts = path.split("\\")
        if (
            len(parts) < 3
            or len(path) > 230
            or not re.fullmatch("[A-Za-z]:", parts[0])
            or any(
                not part
                or part.endswith((".", " "))
                or re.search(r'[\x00-\x1f/:*?"<>|~]', part)
                or re.fullmatch(
                    r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]",
                    part.split(".")[0].rstrip(),
                    re.I,
                )
                for part in parts[1:]
            )
        ):
            raise ValueError("Expected an absolute local file in a private directory")
