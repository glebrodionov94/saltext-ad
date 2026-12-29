"""Enable a forest-wide AD optional feature."""

RESOURCE = "ADOptionalFeature"
KEYS = ("forest_fqdn", "feature_name")
SECRETS = ("enterprise_administrator_credential",)
REQUIRED = SECRETS
ABSENT = False
FIELDS = {
    "forest_fqdn": "str",
    "feature_name": "str",
    "enterprise_administrator_credential": "str",
    "allow_enable": "bool",
}
EXAMPLE = {
    "forest_fqdn": "example.test",
    "feature_name": "Recycle Bin Feature",
    "enterprise_administrator_credential": "ad:enterprise",
    "allow_enable": True,
}


def validate(settings, ensure):
    if "enterprise_administrator_credential" not in settings:
        raise ValueError("An enterprise administrator credential reference is required")
