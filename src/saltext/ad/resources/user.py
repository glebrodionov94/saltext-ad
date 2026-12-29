"""ADUser declarative settings."""

import base64
import re
from types import SimpleNamespace
from uuid import UUID

RESOURCE = "ADUser"
EXAMPLE = {"user_name": "ada", "domain_name": "example.test"}
KEYS = ("user_name", "domain_name")
SECRETS = ("credential", "password")
READ = ("domain_controller", "attribute_names")
ABSENT = True
FIELDS = {
    "user_name": "str",
    "credential": "str",
    "domain_controller": "str",
    "path": "str",
    "domain_name": "str",
    "restore_from_recycle_bin": "bool",
    "common_name": "str",
    "password": "str",
    "password_never_resets": "bool",
    "password_authentication": ("Default", "Negotiate"),
    "expected_object_guid": "str",
    "expected_pwd_last_set": "str",
    "user_principal_name": "text",
    "display_name": "text",
    "given_name": "text",
    "initials": "text",
    "surname": "text",
    "description": "text",
    "street_address": "text",
    "po_box": "text",
    "city": "text",
    "state": "text",
    "postal_code": "text",
    "country": "text",
    "department": "text",
    "division": "text",
    "company": "text",
    "office": "text",
    "job_title": "text",
    "email_address": "text",
    "employee_id": "text",
    "employee_number": "text",
    "home_directory": "text",
    "home_drive": "text",
    "home_page": "text",
    "profile_path": "text",
    "logon_script": "text",
    "notes": "text",
    "office_phone": "text",
    "mobile_phone": "text",
    "fax": "text",
    "pager": "text",
    "ip_phone": "text",
    "home_phone": "text",
    "manager": "text",
    "logon_workstations": "text",
    "organization": "text",
    "other_name": "text",
    "service_principal_names": "list",
    "proxy_addresses": "list",
    "admin_description": "text",
    "phonetic_display_name": "text",
    "preferred_language": "text",
    "simple_display_name": "text",
    "enabled": "bool",
    "password_never_expires": "bool",
    "cannot_change_password": "bool",
    "change_password_at_logon": "bool",
    "trusted_for_delegation": "bool",
    "account_not_delegated": "bool",
    "allow_reversible_password_encryption": "bool",
    "compound_identity_supported": "bool",
    "password_not_required": "bool",
    "smartcard_logon_required": "bool",
    "thumbnail_photo": "text",
    "attributes": "dict",
    "attributes_to_include": "dict",
    "attributes_to_exclude": "dict",
    "attributes_to_clear": "list",
    "attribute_names": "list",
}


_DEFAULT = set(
    "employeetype departmentnumber roomnumber businesscategory personaltitle othertelephone othermobile othermailbox otherhomephone otherpager otherfacsimiletelephonenumber".split()
) | {f"extensionattribute{i}" for i in range(1, 16)}
_RESERVED = set(
    """altsecurityidentities useraccountcontrol unicodepwd userpassword pwdlastset
    serviceprincipalname mail cn samaccountname distinguishedname name objectguid objectsid
    proxyaddresses userprincipalname usercertificate userSMIMECertificate nTSecurityDescriptor
    description member memberof primarygroupid sidhistory lockouttime accountexpires
    scriptpath profilepath homedirectory homedrive userparameters supplementalcredentials
    uid uidnumber gidnumber loginshell unixhomedirectory sshpublickey admincount
    userworkstations logonhours objectclass managedby manager thumbnailphoto""".lower().split()
)


def for_minion(opts):
    """Extra names come only from the minion configuration, never the state."""
    return SimpleNamespace(
        KEYS=KEYS,
        READ=READ,
        FIELDS=FIELDS,
        SECRETS=SECRETS,
        ABSENT=ABSENT,
        validate=lambda settings, ensure: validate(
            settings, ensure, opts.get("ad_user_ldap_attributes", [])
        ),
    )


def _ldap(settings, ensure, extra):
    if not isinstance(extra, list) or not all(isinstance(n, str) for n in extra):
        raise ValueError("Invalid ad_user_ldap_attributes configuration")
    allowed = _DEFAULT | {n.lower() for n in extra}

    def key(name):
        if not isinstance(name, str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9-]{0,62}", name
        ):
            raise ValueError("Invalid LDAP name")
        k = name.lower()
        if (
            k not in allowed
            or k in _RESERVED
            or k.startswith(
                ("msds-", "ms-ds-", "mslaps-", "ms-mcs-", "msauth", "msdscloud")
            )
        ):
            raise ValueError("LDAP attribute not permitted")
        return k

    if "attribute_names" in settings:
        if ensure != "get" or not settings["attribute_names"]:
            raise ValueError("attribute_names requires get and a nonempty list")
        for name in settings["attribute_names"]:
            key(name)
    modes = {}
    for mode in (
        "attributes",
        "attributes_to_include",
        "attributes_to_exclude",
        "attributes_to_clear",
    ):
        if mode not in settings:
            continue
        data = settings[mode]
        if not data or settings.get("restore_from_recycle_bin"):
            raise ValueError("Use nonempty LDAP operations separately from restore")
        for name in data:
            k = key(name)
            seen = modes.setdefault(k, {})
            if mode in seen or (
                seen and ({mode, *seen} & {"attributes", "attributes_to_clear"})
            ):
                raise ValueError("Overlapping LDAP operations")
            if mode == "attributes_to_clear":
                seen[mode] = set()
                continue
            values = data[name]
            if mode == "attributes" and isinstance(values, str):
                values = [values]
            if (
                not isinstance(values, list)
                or not values
                or not all(
                    isinstance(v, str) and v.strip() and "\0" not in v for v in values
                )
            ):
                raise ValueError("Expected nonempty LDAP strings")
            folded = {v.casefold() for v in values}
            if len(folded) != len(values) or any(
                folded & prior for prior in seen.values()
            ):
                raise ValueError("Duplicate or conflicting LDAP values")
            seen[mode] = folded


def validate(settings, ensure, extra=None):
    """Require unambiguous SAM selectors and unordered, unique collections."""
    _ldap(settings, ensure, [] if extra is None else extra)
    sam = settings[KEYS[0]]
    if (
        sam != sam.strip()
        or sam.endswith(("$", "."))
        or any(ch in r'"/\[]:;|=,+*?<>' or ord(ch) < 32 for ch in sam)
    ):
        raise ValueError("Expected a bare SAM name without trailing dollar sign")
    for key in ("service_principal_names", "proxy_addresses"):
        values = settings.get(key, [])
        if len({item.casefold() for item in values}) != len(values):
            raise ValueError("Duplicate account property values")
    if settings.get("change_password_at_logon") and settings.get(
        "password_never_expires"
    ):
        raise ValueError("Incompatible password flags")
    guards = {"expected_object_guid", "expected_pwd_last_set"}
    if settings.get("password_never_resets") is False:
        required = guards | {"password", "domain_controller"}
        allowed = (
            required
            | set(KEYS)
            | {"credential", "password_never_resets", "password_authentication"}
        )
        if required - settings.keys() or settings.keys() - allowed:
            raise ValueError(
                "Password reset requires a separate guarded request on one DC"
            )
        guid = settings["expected_object_guid"]
        stamp = settings["expected_pwd_last_set"]
        if (
            str(UUID(guid)) != guid.lower()
            or not re.fullmatch("[1-9][0-9]{0,18}", stamp)
            or int(stamp) >= 2**63
        ):
            raise ValueError("Expected object GUID and positive pwdLastSet string")
    elif (guards | {"password_authentication"}) & settings.keys():
        raise ValueError("Password reset is not enabled")
    if settings.get("thumbnail_photo"):
        if re.fullmatch(
            r"[A-Za-z]:[\\/][^:*?\"<>|\x00-\x1f]+\.[jJ][pP][eE]?[gG]",
            settings["thumbnail_photo"],
        ):
            return
        try:
            photo = base64.b64decode(settings["thumbnail_photo"], validate=True)
        except ValueError:
            raise ValueError("Expected a base64 thumbnail") from None
        if len(photo) > 102400:
            raise ValueError("Thumbnail exceeds 100 KiB")
