"""Bounded domain readiness check."""

import re

RESOURCE = "WaitForADDomain"
KEYS = ("domain_name",)
READ = (
    "site_name",
    "wait_for_valid_credentials",
    "wait_timeout",
    "restart_count",
    "discovery_method",
)
SECRETS = ("credential",)
ABSENT = False
EXAMPLE = {"domain_name": "example.test"}
FIELDS = {
    "domain_name": "str",
    "site_name": "str",
    "discovery_method": ("ADWS", "FindOne"),
    "credential": "str",
    "wait_timeout": "int",
    "restart_count": "int",
    "wait_for_valid_credentials": "bool",
}


def _dns(name):
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or labels[-1].isdigit()
        or not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", x)
            for x in labels
        )
    ):
        raise ValueError("Expected a DNS domain name")


def validate(settings, ensure):
    _dns(settings["domain_name"])
    if not 0 <= settings.get("restart_count", 0) <= 10:
        raise ValueError("restart_count must be 0..10")
    if not 0 <= settings.get("wait_timeout", 300) <= 3300:
        raise ValueError("wait_timeout must be 0..3300 seconds")
