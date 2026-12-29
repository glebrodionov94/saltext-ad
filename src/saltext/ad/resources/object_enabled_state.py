"""Manage Enabled on an existing computer account."""

RESOURCE = "ADObjectEnabledState"
EXAMPLE = {"identity": "CLU_CNO01", "object_class": "Computer", "enabled": True}
FIELDS = {
    "identity": "str",
    "object_class": ("Computer",),
    "enabled": "bool",
    "domain_controller": "str",
    "credential": "str",
}
KEYS = ("identity", "object_class")
REQUIRED = ("enabled",)
READ = ("domain_controller",)
SECRETS = ("credential",)
ABSENT = False
