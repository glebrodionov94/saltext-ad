"""One explicit, object-specific Active Directory access rule."""

import re
from uuid import UUID

RESOURCE = "ADObjectPermissionEntry"
EXAMPLE = {
    "path": "OU=Computers,DC=example,DC=test",
    "identity_reference": "EXAMPLE\\Auditors",
    "access_control_type": "Allow",
    "object_type": "00000000-0000-0000-0000-000000000000",
    "active_directory_security_inheritance": "Descendents",
    "inherited_object_type": "computer",
    "active_directory_rights": ["ReadProperty"],
}
FIELDS = {
    "path": "str",
    "identity_reference": "str",
    "access_control_type": ("Allow", "Deny"),
    "object_type": "str",
    "active_directory_security_inheritance": (
        "All",
        "Children",
        "Descendents",
        "None",
        "SelfAndChildren",
    ),
    "inherited_object_type": "str",
    "active_directory_rights": "list",
}
KEYS = (
    "path",
    "identity_reference",
    "access_control_type",
    "object_type",
    "active_directory_security_inheritance",
    "inherited_object_type",
)
REQUIRED = ("active_directory_rights",)
ABSENT = True
_RIGHTS = frozenset(
    "AccessSystemSecurity CreateChild Delete DeleteChild DeleteTree ExtendedRight GenericAll "
    "GenericExecute GenericRead GenericWrite ListChildren ListObject ReadControl ReadProperty "
    "Self Synchronize WriteDacl WriteOwner WriteProperty".split()
)


def validate(settings, ensure):
    if not re.match(r"(?:[a-zA-Z][a-zA-Z0-9-]*|[0-9.]+)=.", settings["path"]):
        raise ValueError("Expected an AD distinguished name")
    if settings["active_directory_security_inheritance"] == "None":
        if UUID(settings["inherited_object_type"]).int:
            raise ValueError("Inheritance None requires the zero inherited GUID")
    rights = settings.get("active_directory_rights")
    if rights is not None and (not rights or not _RIGHTS.issuperset(rights)):
        raise ValueError("Expected a nonempty list of ActiveDirectoryRights flags")
