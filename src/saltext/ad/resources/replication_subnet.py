"""AD replication subnet and site assignment."""

from ipaddress import ip_network

RESOURCE = "ADReplicationSubnet"
EXAMPLE = {"name": "10.21.0.0/24", "site": "Branch"}
FIELDS = {"name": "str", "site": "str", "description": "text", "location": "text"}
KEYS = ("name",)
REQUIRED = ("site",)
ABSENT = True


def validate(settings, ensure):
    name = settings["name"]
    try:
        network = ip_network(name)
    except ValueError:
        raise ValueError("Invalid subnet network or prefix") from None
    if "%" in name or not name.endswith(f"/{network.prefixlen}"):
        raise ValueError("Expected CIDR notation")
