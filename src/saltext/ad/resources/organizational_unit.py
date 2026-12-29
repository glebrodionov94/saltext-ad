"""Manage an OU directly under a specified parent DN."""

RESOURCE = "ADOrganizationalUnit"
EXAMPLE = {"name": "Engineering", "path": "DC=example,DC=test"}
FIELDS = {
    "name": "str",
    "path": "str",
    "protected_from_accidental_deletion": "bool",
    "description": "text",
    "domain_controller": "str",
    "restore_from_recycle_bin": "bool",
    "credential": "str",
}
KEYS = ("name", "path")
READ = ("domain_controller", "protected_from_accidental_deletion")
SECRETS = ("credential",)
ABSENT = True


def validate(settings, ensure):
    """Require explicit consent to unlock an OU as part of deletion."""
    if "protected_from_accidental_deletion" in settings and (
        ensure == "get"
        or (ensure == "absent" and settings["protected_from_accidental_deletion"])
    ):
        raise ValueError("Only false is allowed on removal; omit protection on read")
