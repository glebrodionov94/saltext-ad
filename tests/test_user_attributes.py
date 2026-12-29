import pytest
from saltext.ad import engine
from saltext.ad.resources import user


def validate(extra, operation="present", spec=user):
    engine.validate(spec, {**user.EXAMPLE, **extra}, operation)


def test_salt_nested_mapping():
    from collections import OrderedDict

    validate({"attributes": OrderedDict(employeeType="Staff")})


def test_modes():
    validate(
        {
            "attributes": {"employeeType": "Staff", "extensionAttribute15": "ok"},
            "attributes_to_include": {"otherTelephone": ["1"]},
            "attributes_to_exclude": {"otherTelephone": ["2"]},
            "attributes_to_clear": ["roomNumber"],
        }
    )
    validate({"attribute_names": ["employeeType"]}, "get")
    validate(
        {"attributes": {"acmeBranch": "North"}},
        spec=user.for_minion({"ad_user_ldap_attributes": ["acmeBranch"]}),
    )


@pytest.mark.parametrize(
    "extra",
    [
        {"attributes": {"altSecurityIdentities": "x"}},
        {"attributes": {"acmeBranch": "x"}},
        {"attributes": {"employeeType": None}},
        {"attributes": {"employeeType": " "}},
        {"attributes": {"otherTelephone": []}},
        {"attributes": {"extensionAttribute16": "x"}},
        {"attributes": {"otherTelephone": ["a", "A"]}},
        {"attributes_to_exclude": {"otherTelephone": "x"}},
        {"attributes_to_clear": ["employeeType"], "attributes": {"EmployeeType": "x"}},
        {
            "attributes_to_include": {"otherTelephone": ["a"]},
            "attributes_to_exclude": {"OTHERTELEPHONE": ["A"]},
        },
        {"attributes": {"employeeType": "x", "EMPLOYEETYPE": "y"}},
        {"attribute_names": ["employeeType"]},
        {"attributes_to_clear": ["unicodePwd"]},
        {"attributes": {"otherTelephone)(cn=*": "x"}},
    ],
)
def test_invalid(extra):
    with pytest.raises(engine.Invalid):
        validate(extra)


@pytest.mark.parametrize(
    "name",
    [
        "altSecurityIdentities",
        "unicodePwd",
        "msDS-KeyCredentialLink",
        "userAccountControl",
        "servicePrincipalName",
        "mail",
    ],
)
def test_reserved(name):
    with pytest.raises(engine.Invalid):
        validate(
            {"attributes": {name: "x"}},
            spec=user.for_minion({"ad_user_ldap_attributes": [name]}),
        )
