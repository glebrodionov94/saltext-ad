"""Local DFSR machine configuration."""

RESOURCE = "ADDomainControllerProperties"
EXAMPLE = {"is_single_instance": "Yes", "content_freshness": 60}
FIELDS = {"is_single_instance": ("Yes",), "content_freshness": "int"}
KEYS = ("is_single_instance",)
ABSENT = False


def validate(settings, ensure):
    if not 0 <= settings.get("content_freshness", 0) <= 0xFFFFFFFF:
        raise ValueError("content_freshness must be UInt32")
