"""Forest KDS root key selected by UTC effective time."""

from datetime import datetime
import re

RESOURCE = "ADKDSKey"
EXAMPLE = {"effective_time": "2035-01-01T13:00:00Z"}
FIELDS = {
    "effective_time": "str",
    "time_format": ("utc", "local", "dsc"),
    "allow_unsafe_effective_time": "bool",
    "force_remove": "bool",
}
KEYS = ("effective_time",)
READ = ("force_remove", "time_format")
ABSENT = True


def validate(settings, ensure):
    value = settings["effective_time"]
    if settings.get("time_format") == "local":
        if not re.fullmatch(
            r"(?:[0-9]{4}[-./][0-9]{1,2}[-./][0-9]{1,2}|"
            r"[0-9]{1,2}[-./][0-9]{1,2}[-./][0-9]{4})"
            r"(?: [0-9]{1,2}:[0-9]{2}(?::[0-9]{2})?(?: [AaPp][Mm])?)?",
            value,
        ):
            raise ValueError("Expected a numeric local date with a four-digit year")
    elif settings.get("time_format") != "dsc":
        try:
            if not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z",
                value,
            ):
                raise ValueError
            if datetime.fromisoformat(value[:19]).year < 1601:
                raise ValueError
        except ValueError:
            raise ValueError(
                "Invalid UTC effective_time; expected YYYY-MM-DDTHH:MM:SS[.fffffff]Z"
            ) from None
    if settings.get("force_remove") and ensure != "absent":
        raise ValueError("force_remove requires absent")
    if settings.get("allow_unsafe_effective_time") and ensure != "present":
        raise ValueError("allow_unsafe_effective_time requires present")
