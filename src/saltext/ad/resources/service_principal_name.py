"""Manage a single service principal name within the selected domain."""

RESOURCE = "ADServicePrincipalName"
EXAMPLE = {"service_principal_name": "HTTP/web.example.test", "account": "WEB$"}
FIELDS = {
    "service_principal_name": "str",
    "account": "str",
    "allow_reassign": "bool",
    "domain_controller": "str",
    "credential": "str",
}
KEYS = ("service_principal_name",)
REQUIRED = ("account",)
READ = ("domain_controller", "account", "allow_reassign")
SECRETS = ("credential",)
ABSENT = True


def validate(settings, ensure):
    """An optional account on removal is an ownership guard, not a read filter."""
    if ensure == "get" and ("account" in settings or "allow_reassign" in settings):
        raise ValueError("Read SPN ownership by service_principal_name only")
