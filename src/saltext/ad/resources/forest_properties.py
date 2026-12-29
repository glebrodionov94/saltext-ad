"""Manage alternate forest suffix sets and tombstone retention."""

RESOURCE = "ADForestProperties"
KEYS = ("forest_name",)
SECRETS = ("credential",)
ABSENT = False
_SUFFIXES = ("user_principal_name_suffix", "service_principal_name_suffix")
FIELDS = {
    "forest_name": "str",
    "credential": "str",
    "tombstone_lifetime": "int",
    **{key + op: "list" for key in _SUFFIXES for op in ("", "_to_add", "_to_remove")},
}
EXAMPLE = {"forest_name": "example.test", "user_principal_name_suffix_to_add": ["alias.test"]}


def validate(settings, ensure):
    if not 2 <= settings.get("tombstone_lifetime", 2) <= 2147483647:
        raise ValueError("Tombstone lifetime must be 2..2147483647 days")
    for key in _SUFFIXES:
        add, remove = key + "_to_add", key + "_to_remove"
        if key in settings and (add in settings or remove in settings):
            raise ValueError("Use either replacement or incremental suffix changes")
        values = [v.casefold() for k in (key, add, remove) for v in settings.get(k, [])]
        if len(values) != len(set(values)):
            raise ValueError("Repeated or conflicting suffixes")
