"""Isolated provider checks using the directory harness (no AD module)."""

import pytest

from test_directory import GROUP, OU, SPN, invoke


SID = "S-1-5-21-1-2-3-1000"
OTHER = "S-1-5-21-1-2-3-1001"
LINKS = """
function Set-ADGroup($Identity,$Add,$Remove,$Server) {
    if ($Identity -ne 'id' -or $Server -ne 'dc.test') { throw 'scope' }
    foreach ($v in $Add.member) { $script:writes+='add:'+$v }
    foreach ($v in $Remove.member) { $script:writes+='remove:'+$v }
}
"""


def test_multidomain_members():
    remote = r"CN=Bob\, Jr,DC=child,DC=test"
    settings = dict(
        group_name="ops",
        domain_controller="dc.test",
        membership_attribute="DistinguishedName",
        members=[remote],
    )
    mocks = (
        GROUP
        + LINKS
        + r"""
function Get-ADForest($Server) {
    if ($Server -ne 'dc.test') { throw 'wrong forest' }
    [pscustomobject]@{Domains=@('test','child.test')}
}
function Get-ADObject($Identity,$Server) {
    if ($Identity -eq 'CN=Bob\, Jr,DC=child,DC=test' -and $Server -eq 'child.test') {
        return [pscustomobject]@{DistinguishedName=$Identity;ObjectSID='S-1-5-21-1-2-3-1000'}
    }
    if ($Identity -ne 'CN=Alice,DC=test' -or $Server -ne 'dc.test') { throw 'scope' }
    [pscustomobject]@{DistinguishedName=$Identity;ObjectSID='S-1-5-21-1-2-3-1001'}
}
"""
    )
    plan, writes = invoke("group", settings, mocks)
    assert not writes and plan["changes"]["members"]["new"] == [remote]
    assert invoke("group", settings, mocks, apply=True) == (
        plan,
        [f"add:<SID={SID}>", f"remove:<SID={OTHER}>"],
    )
    repeat, writes = invoke(
        "group", settings, mocks.replace("CN=Alice,DC=test", remote), apply=True
    )
    assert not writes and repeat["changes"] == {}
    bad = mocks.replace("'test','child.test'", "'test'")
    result, writes = invoke("group", settings, bad, apply=True)
    assert not writes and "error" in result


TRUST = (
    GROUP.replace("CN=Alice,DC=test", f"CN={SID},CN=ForeignSecurityPrincipals,DC=test")
    + LINKS
    + r"""
function Get-ADGroupMember {
    throw [System.Management.Automation.ErrorRecord]::new(
        [Exception]::new('trust'), 'ActiveDirectoryServer:0,Microsoft.ActiveDirectory.Management.Commands.GetADGroupMember',
        [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
}
function Get-ADObject($Identity,$Server) {
    if ($Server -ne 'dc.test' -or $Identity -notlike 'CN=S-*,CN=ForeignSecurityPrincipals,DC=test') { throw 'scope' }
    [pscustomobject]@{ObjectClass='foreignSecurityPrincipal';ObjectSID='S-1-5-21-1-2-3-1000';DistinguishedName=$Identity}
}
function Mock-Account($value) { 'CONTOSO\Alice' }
function Mock-Sid($value) {
    if ($value -eq 'CONTOSO\Alice') { return 'S-1-5-21-1-2-3-1000' }
    if ($value -eq 'FABRIKAM\Alice') { return 'S-1-5-21-1-2-3-1001' }
    throw 'unresolved'
}
"""
)


def test_trust_sam_and_sid():
    settings = dict(group_name="ops", domain_controller="dc.test")
    result, writes = invoke("group", settings, TRUST, "get")
    assert not writes and result["current"]["members"] == [r"CONTOSO\Alice"]
    result, writes = invoke(
        "group",
        dict(settings, membership_attribute="SID", members=[SID]),
        TRUST,
        apply=True,
    )
    assert not writes and result["changes"] == {}
    result, writes = invoke(
        "group", dict(settings, members=[r"FABRIKAM\Alice"]), TRUST, apply=True
    )
    assert writes == [f"add:<SID={OTHER}>", f"remove:<SID={SID}>"]
    assert result["changes"]["members"]["old"] == [r"CONTOSO\Alice"]
    bad = TRUST.replace("ActiveDirectoryServer:0", "accessDenied")
    result, writes = invoke("group", settings, bad, "get")
    assert not writes and "error" in result


def test_guid_and_sid_links():
    guid = "aaaaaaaa-1111-2222-3333-444444444444"
    mocks = (
        GROUP.replace("'CN=Alice,DC=test'", "")
        + "\nfunction Get-ADGroupMember {}\n"
        + LINKS
        + """
function Get-ADObject($Identity) { [pscustomobject]@{ObjectGUID=$Identity; ObjectSID='S-1-5-21-1-2-3-1000'} }
"""
    )
    for attr, value in [("ObjectGUID", guid), ("SID", SID)]:
        settings = dict(
            group_name="ops",
            domain_controller="dc.test",
            membership_attribute=attr,
            members=[value],
        )
        result, writes = invoke("group", settings, mocks, apply=True)
        assert (
            writes == [f"add:<SID={SID}>"] and result["changes"]["members"]["old"] == []
        )


def test_qualified_local_alias_noop():
    settings = dict(group_name="ops", members=[r"CONTOSO\Alice"])
    mocks = GROUP + "\nfunction Mock-Sid { 'S-1-5-21-1-2-3-1001' }"
    result, writes = invoke("group", settings, mocks, apply=True)
    assert result.get("changes") == {} and not writes
    settings["members_to_exclude"] = settings.pop("members")
    result, writes = invoke("group", settings, mocks, apply=True)
    assert writes == [f"remove:<SID={OTHER}>"]


def test_spn_multiple_owners():
    from saltext.ad import engine
    from saltext.ad.resources import service_principal_name as spec

    slug = "service_principal_name"
    keys = {slug: "HTTP/web"}
    mocks = SPN.replace(
        "    [pscustomobject]@{ObjectGUID='old'",
        "    [pscustomobject]@{ObjectGUID='new';SamAccountName='web$'}\n    [pscustomobject]@{ObjectGUID='old'",
    )
    read, writes = invoke(slug, keys, mocks, "get")
    assert not writes and read["current"]["account"] == "other;web$"
    for ensure in ("absent", "present"):
        settings = dict(keys, account="web$") if ensure == "present" else keys.copy()
        failed, writes = invoke(slug, settings, mocks, ensure, True)
        assert not writes and "error" in failed
        settings["allow_reassign"] = True
        engine.validate(spec, settings, ensure)
        plan, writes = invoke(slug, settings, mocks, ensure)
        assert not writes and plan["changes"]["account"]["old"] == "other;web$"
        applied, writes = invoke(slug, settings, mocks, ensure, True)
        assert applied == plan and writes == (
            ["old", "HTTP/web"]
            if ensure == "present"
            else ["old", "HTTP/web", "new", "HTTP/web"]
        )


def test_spn_guarded_absence():
    from saltext.ad import engine
    from saltext.ad.resources import service_principal_name as spec

    settings = dict(service_principal_name="HTTP/web", account="web$")
    engine.validate(spec, settings, "absent")
    failed, writes = invoke("service_principal_name", settings, SPN, "absent", True)
    assert "error" in failed and not writes


def test_spn_stale_readback(monkeypatch):
    from saltext.ad import engine
    from saltext.ad.resources import service_principal_name as spec

    attempts = []

    def provider(slug, payload):
        reply, writes = invoke(slug, mocks=SPN, **payload)
        attempts.append(writes)
        return reply

    monkeypatch.setattr(engine, "invoke", provider)
    settings = dict(
        service_principal_name="HTTP/web", account="web$", allow_reassign=True
    )
    with pytest.raises(engine.Failure):
        engine.execute("service_principal_name", spec, settings, "present", False, None)
    assert attempts == [[], ["old", "HTTP/web", "new", "HTTP/web"], []]


def test_ou_explicit_unlock_and_delete():
    from saltext.ad import engine
    from saltext.ad.resources import organizational_unit as spec

    settings = dict(
        name="R*D", path="DC=test", protected_from_accidental_deletion=False
    )
    engine.validate(spec, settings, "absent")
    with pytest.raises(engine.Invalid):
        engine.validate(
            spec, dict(settings, protected_from_accidental_deletion=True), "absent"
        )
    plan, writes = invoke("organizational_unit", settings, OU, "absent")
    assert (
        not writes
        and plan["changes"]["protected_from_accidental_deletion"]["new"] is False
    )
    assert invoke("organizational_unit", settings, OU, "absent", True) == (
        plan,
        ["id", None, False, "id"],
    )
    failed, writes = invoke(
        "organizational_unit",
        settings,
        OU.replace("OU=R*D,DC=test", "OU=R*D,DC=other"),
        "absent",
        True,
    )
    assert not writes and "error" in failed


def test_computer_read_server_and_enabled():
    settings = dict(
        identity="CLU_CNO01", object_class="Computer", domain_controller="dc.test"
    )
    mock = """
function Get-ADComputer($Identity,$Server,$Properties) {
    if ($Server -ne 'dc.test' -or $Properties -ne 'Enabled') {throw 'scope'}
    [pscustomobject]@{ObjectGUID='id'; Enabled=$false}
}
"""
    result, writes = invoke("object_enabled_state", settings, mock, "get")
    assert not writes and result.get("current") == dict(settings, enabled=False)


def test_fsp_dn_sid_link():
    dn = f"CN={SID},CN=ForeignSecurityPrincipals,DC=test"
    settings = dict(
        group_name="ops",
        domain_controller="dc.test",
        members_to_include=[dn],
        membership_attribute="DistinguishedName",
    )
    result, writes = invoke("group", settings, GROUP + LINKS, apply=True)
    assert writes == [f"add:<SID={SID}>"] and result["changes"]["members"]["old"] == [
        "CN=Alice,DC=test"
    ]


def test_group_rejects_incomplete_snapshot():
    bad = GROUP.replace("GroupScope='Global'", "GroupScope=$null")
    result, writes = invoke(
        "group", dict(group_name="ops", group_scope="DomainLocal"), bad, apply=True
    )
    assert not writes and "error" in result


@pytest.mark.parametrize(
    "attribute,value",
    [
        ("SID", "BA"),
        ("SID", "S-1-5-21-1-01"),
        ("ObjectGUID", "not-guid"),
        ("SamAccountName", "EXAMPLE\\"),
        ("SamAccountName", "a\\b\\c"),
        ("DistinguishedName", "CN=wrong"),
    ],
)
def test_invalid_membership_selector(attribute, value):
    from saltext.ad import engine
    from saltext.ad.resources import group

    with pytest.raises(engine.Invalid):
        engine.validate(
            group,
            dict(group_name="ops", membership_attribute=attribute, members=[value]),
            "present",
        )


def test_inconsistent_principal_snapshot():
    mocks = GROUP.replace(
        "SamAccountName='alice'",
        "SamAccountName='alice';DistinguishedName='CN=other,DC=test'",
    )
    failed, writes = invoke(
        "group", dict(group_name="ops", members=[]), mocks, apply=True
    )
    assert "error" in failed and not writes
