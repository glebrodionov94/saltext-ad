"""Domain-wide password policy; durations are minutes."""

RESOURCE = "ADDomainDefaultPasswordPolicy"
EXAMPLE = {"domain_name": "example.test", "min_password_length": 14}
KEYS = ("domain_name",)
ABSENT = False
READ = ("domain_controller",)
SECRETS = ("credential",)
FIELDS = {
    "domain_controller": "str",
    "credential": "str",
    "complexity_enabled": "bool",
    "reversible_encryption_enabled": "bool",
    "min_password_length": "int",
    "password_history_count": "int",
    "lockout_threshold": "int",
    "lockout_duration": "int",
    "lockout_observation_window": "int",
    "min_password_age": "int",
    "max_password_age": "int",
    "domain_name": "str",
}


def validate(settings, ensure):
    for key in ("min_password_length", "password_history_count", "lockout_threshold"):
        if key in settings and not 0 <= settings[key] <= 65535:
            raise ValueError("Password policy count out of range")
    for key in ("lockout_duration", "lockout_observation_window", "min_password_age", "max_password_age"):
        if key in settings and not 0 <= settings[key] <= 4294967295:
            raise ValueError("Duration in minutes out of range")
