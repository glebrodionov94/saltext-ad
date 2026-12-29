"""Manage a two-sided external or forest trust."""

import re

RESOURCE = "ADDomainTrust"
KEYS = ("source_domain_name", "target_domain_name")
READ = ("trust_type", "trust_direction", "allow_trust_recreation")
SECRETS = ("target_credential",)
REQUIRED = ("trust_type", "trust_direction", "target_credential")
ABSENT = True
FIELDS = {
    "source_domain_name": "str",
    "target_domain_name": "str",
    "target_credential": "str",
    "trust_type": ("External", "Forest"),
    "trust_direction": ("Bidirectional", "Inbound", "Outbound"),
    "allow_trust_recreation": "bool",
}
EXAMPLE = {
    "source_domain_name": "example.test",
    "target_domain_name": "partner.test",
    "target_credential": "ad:partner",
    "trust_type": "External",
    "trust_direction": "Inbound",
}


def validate(settings, ensure):
    for key in KEYS:
        name = settings[key]
        if len(name) > 253 or not all(
            re.fullmatch(r"[^\W_](?:[\w-]{0,61}[^\W_])?", label)
            for label in name.split(".")
        ):
            raise ValueError("Trust endpoints must be DNS names without ports or paths")
    source, target = (settings[k].casefold() for k in KEYS)
    if not source or not target or source == target:
        raise ValueError("Two distinct DNS names are required")
    if ensure != "get" and not {"trust_type", "target_credential"} <= settings.keys():
        raise ValueError("Trust changes require a type and target credential reference")
