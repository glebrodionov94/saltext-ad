"""Manage the AD domain functional level with direction guards."""

RESOURCE = "ADDomainFunctionalLevel"
KEYS = ("domain_identity",)
REQUIRED = ("domain_mode",)
ABSENT = False
FIELDS = {
    "domain_identity": "str",
    "domain_mode": (
        "Windows2008R2Domain",
        "Windows2012Domain",
        "Windows2012R2Domain",
        "Windows2016Domain",
        "Windows2025Domain",
    ),
    "allow_raise": "bool",
}
EXAMPLE = {
    "domain_identity": "example.test",
    "domain_mode": "Windows2016Domain",
    "allow_raise": True,
}
FIELDS["lower_from"] = FIELDS["domain_mode"]


def validate(settings, ensure):
    if "lower_from" in settings:
        modes = FIELDS["domain_mode"]
        if settings.get("allow_raise") or modes.index(
            settings["lower_from"]
        ) <= modes.index(settings["domain_mode"]):
            raise ValueError(
                "lower_from requires a strictly lower target without allow_raise"
            )
