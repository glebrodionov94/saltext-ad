"""AD replication site link with incremental site membership."""

RESOURCE = "ADReplicationSiteLink"
EXAMPLE = {"name": "HQ-Branch", "sites_included": ["HQ", "Branch"]}
FIELDS = {
    "name": "str",
    "description": "text",
    "cost": "int",
    "replication_frequency_in_minutes": "int",
    "sites_included": "list",
    "sites_excluded": "list",
    "allow_single_site": "bool",
    "option_change_notification": "bool",
    "option_two_way_sync": "bool",
    "option_disable_compression": "bool",
}
KEYS = ("name",)
ABSENT = True
READ = ("sites_excluded",)


def validate(settings, ensure):
    if ensure == "absent" and "sites_excluded" in settings:
        raise ValueError("Delete a site link by name only")
    if not 1 <= settings.get("cost", 1) <= 32767:
        raise ValueError("cost must be 1..32767")
    if not 15 <= settings.get("replication_frequency_in_minutes", 15) <= 10080:
        raise ValueError("replication frequency must be 15..10080 minutes")
    included = {site.casefold() for site in settings.get("sites_included", ())}
    if any(site.casefold() in included for site in settings.get("sites_excluded", ())):
        raise ValueError("Included and excluded sites must be disjoint")
