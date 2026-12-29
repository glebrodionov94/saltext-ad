"""AD replication site, with opt-in rename of the initial site."""

RESOURCE = "ADReplicationSite"
EXAMPLE = {"name": "Branch"}
FIELDS = {"name": "str", "description": "text", "rename_default_first_site_name": "bool"}
KEYS = ("name",)
ABSENT = True
READ = ("rename_default_first_site_name",)


def validate(settings, ensure):
    if ensure == "absent" and "rename_default_first_site_name" in settings:
        raise ValueError("Delete a site by name only")
