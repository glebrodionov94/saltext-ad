"""Read-only subset of the user contract; never resolve a user password."""

from . import user

KEYS = user.KEYS
READ = ("domain_controller",)
SECRETS = ("credential",)
ABSENT = False
FIELDS = {key: user.FIELDS[key] for key in KEYS + READ + SECRETS}
validate = user.validate
