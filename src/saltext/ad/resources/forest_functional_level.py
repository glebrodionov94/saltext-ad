"""Manage the AD forest functional level with direction guards."""

RESOURCE = "ADForestFunctionalLevel"
KEYS = ("forest_identity",)
REQUIRED = ("forest_mode",)
ABSENT = False
FIELDS = {
    "forest_identity": "str",
    "forest_mode": (
        "Windows2008R2Forest",
        "Windows2012Forest",
        "Windows2012R2Forest",
        "Windows2016Forest",
        "Windows2025Forest",
    ),
    "allow_raise": "bool",
}
EXAMPLE = {
    "forest_identity": "example.test",
    "forest_mode": "Windows2016Forest",
    "allow_raise": True,
}
FIELDS["lower_from"] = FIELDS["forest_mode"]


def validate(settings, ensure):
    if "lower_from" in settings:
        modes = FIELDS["forest_mode"]
        if settings.get("allow_raise") or modes.index(
            settings["lower_from"]
        ) <= modes.index(settings["forest_mode"]):
            raise ValueError(
                "lower_from requires a strictly lower target without allow_raise"
            )
