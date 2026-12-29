"""Named password settings object and its direct subjects."""

import re

RESOURCE = "ADFineGrainedPasswordPolicy"
EXAMPLE = {"name": "AdminsPolicy", "precedence": 10}
KEYS = ("name",)
REQUIRED = ("precedence",)
ABSENT = True
READ = ("domain_controller", "remove_protection", "subject_format")
SECRETS = ("credential",)
FIELDS = {
    "domain_controller": "str",
    "credential": "str",
    "complexity_enabled": "bool",
    "reversible_encryption_enabled": "bool",
    "min_password_length": "int",
    "password_history_count": "int",
    "lockout_threshold": "int",
    "lockout_duration": "str",
    "lockout_observation_window": "str",
    "min_password_age": "str",
    "max_password_age": "str",
    "name": "str",
    "precedence": "int",
    "description": "text",
    "display_name": "text",
    "protected_from_accidental_deletion": "bool",
    "remove_protection": "bool",
    "subjects": "list",
    "duration_format": ("invariant", "dsc"),
    "subject_format": ("sam_account_name", "name"),
}
_SPAN = re.compile(
    r"(?:([0-9]{1,8})\.)?([01]?[0-9]|2[0-3]):([0-5]?[0-9])"
    r"(?::([0-5]?[0-9])(?:\.([0-9]{1,7}))?)?"
)


def _duration(value):
    if re.fullmatch(r"[0-9]{1,8}", value):
        days = int(value)
        rest = False
    else:
        if value.count(":") == 3:
            value = value.replace(":", ".", 1)
        match = _SPAN.fullmatch(value)
        if not match:
            raise ValueError("Invalid policy time span")
        days = int(match[1] or 0)
        rest = any(int(part or 0) for part in match.groups()[1:])
    if days > 10675199 or (days == 10675199 and rest):
        raise ValueError("Policy time span exceeds 10675199 days")


def validate(settings, ensure):
    for key in ("min_password_length", "password_history_count", "lockout_threshold"):
        if key in settings and not 0 <= settings[key] <= 65535:
            raise ValueError("Password policy count out of range")
    for key in (
        "lockout_duration",
        "lockout_observation_window",
        "min_password_age",
        "max_password_age",
    ):
        if key in settings and settings.get("duration_format") != "dsc":
            _duration(settings[key])
    if not 1 <= settings.get("precedence", 1) <= 2147483647:
        raise ValueError("Invalid precedence")
    subjects = settings.get("subjects", [])
    if len(set(map(str.casefold, subjects))) != len(subjects):
        raise ValueError("Duplicate policy subjects")
    if ensure != "absent" and settings.get("remove_protection"):
        raise ValueError("remove_protection requires absent")
