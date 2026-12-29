"""Offline Windows PowerShell checks. No module autoloading or directory access."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

RESOURCES = Path(__file__).resolve().parents[1] / "src/saltext/ad/resources"


def invoke(slug, settings, mocks, ensure="present", apply=False):
    script = RESOURCES / (slug + ".ps1")
    assert script.is_file()
    if not shutil.which("powershell.exe"):
        pytest.skip("Windows PowerShell required")
    code = f"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
Import-Module Microsoft.PowerShell.Utility
$PSModuleAutoLoadingPreference='None'
function Import-Module {{}}
function Has($key) {{ $null -ne $s.psobject.Properties[$key] }}
function Credential($value) {{ $value.username }}
$s = ConvertFrom-Json '{json.dumps(settings).replace("'", "''")}'
$ensure='{ensure}'
$apply=${str(apply).lower()}
$script:writes=@()
{mocks}
$source=[IO.File]::ReadAllText('{script.as_posix().replace("'", "''")}')
# Stub Windows account translation, including the trust fallback. Never call LSA.
$source=$source.Replace('$nt.Translate([System.Security.Principal.SecurityIdentifier]).Value','(Mock-Sid $nt.Value)')
$source=$source.Replace('$securityId.Translate([System.Security.Principal.NTAccount]).Value','(Mock-Account $securityId.Value)')
if ($source.Contains('.Translate(')) {{ throw 'Unmocked translation' }}
$body=[scriptblock]::Create($source)
try {{ $result=& $body }} catch {{ $result=@{{error=$_.Exception.Message}} }}
ConvertTo-Json -Compress -Depth 10 @{{response=$result;writes=$script:writes}}
"""
    output = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", code],
        capture_output=True,
        check=True,
        timeout=30,
    )
    result = json.loads(output.stdout)
    return result["response"], result["writes"]


def test_computer_disable():
    from saltext.ad.resources import object_enabled_state as resource

    assert not resource.ABSENT and resource.REQUIRED == ("enabled",)
    settings = dict(resource.EXAMPLE, enabled=False, domain_controller="dc01")
    mocks = """
function Get-ADComputer { [pscustomobject]@{ObjectGUID='id'; Enabled=$true} }
function Set-ADComputer($Identity,$Enabled,$Server) { $script:writes+=@($Identity,$Enabled,$Server) }
"""
    plan, writes = invoke("object_enabled_state", settings, mocks)
    assert not writes and plan["changes"] == {"enabled": {"old": True, "new": False}}
    assert invoke("object_enabled_state", settings, mocks, apply=True) == (
        plan,
        ["id", False, "dc01"],
    )
    repeat, writes = invoke(
        "object_enabled_state", settings, mocks.replace("$true", "$false"), apply=True
    )
    assert not repeat["changes"] and not writes
    failure, writes = invoke(
        "object_enabled_state",
        settings,
        "function Get-ADComputer {throw 'denied'}",
        apply=True,
    )
    assert failure == {"error": "denied"} and not writes


SPN = """
function Get-ADObject($LDAPFilter) {
    if ($LDAPFilter -eq '(sAMAccountName=web$)') { return [pscustomobject]@{ObjectGUID='new';SamAccountName='web$';ObjectClass='computer'} }
    if ($LDAPFilter -ne '(servicePrincipalName=HTTP/web)') { throw 'filter' }
    [pscustomobject]@{ObjectGUID='old';SamAccountName='other'}
}
function Set-ADObject($Identity,$Add,$Remove) {
    if ($Remove) { $script:writes+=@($Identity,$Remove.servicePrincipalName) }
    if ($Add) { $script:writes+=@($Identity,$Add.servicePrincipalName) }
}
"""


def test_spn_rejects_group_before_reassignment():
    slug = "service_principal_name"
    settings = {slug: "HTTP/web", "account": "web$", "allow_reassign": True}
    mocks = SPN.replace("'computer'", "'group'")
    result, writes = invoke(slug, settings, mocks, apply=True)
    assert writes == []
    assert result == {"error": "Invalid SPN target class"}


@pytest.mark.parametrize(
    "account_class", ["user", "msDS-ManagedServiceAccount", "msDS-GroupManagedServiceAccount"]
)
def test_spn_valid_account_classes(account_class):
    slug = "service_principal_name"
    settings = {slug: "HTTP/web", "account": "web$", "allow_reassign": True}
    mocks = SPN.replace("'computer'", f"'{account_class}'")
    result, writes = invoke(slug, settings, mocks, apply=True)
    assert result["changes"]["account"]["new"] == "web$"
    assert writes == ["old", "HTTP/web", "new", "HTTP/web"]


def test_spn_transfer_requires_consent():
    from saltext.ad.resources import service_principal_name as resource

    assert resource.REQUIRED == ("account",)
    slug = "service_principal_name"
    settings = {slug: "HTTP/web", "account": "web$"}
    failure, writes = invoke(slug, settings, SPN, apply=True)
    assert "error" in failure and not writes
    settings["allow_reassign"] = True
    plan, writes = invoke(slug, settings, SPN)
    assert plan["changes"]["account"] == {"old": "other", "new": "web$"} and not writes
    assert invoke(slug, settings, SPN, apply=True) == (
        plan,
        ["old", "HTTP/web", "new", "HTTP/web"],
    )
    repeat, writes = invoke(
        slug,
        settings,
        SPN.replace("'old'", "'new'").replace("other", "web$"),
        apply=True,
    )
    assert not repeat["changes"] and not writes
    removed, writes = invoke(slug, {slug: "HTTP/web"}, SPN, "absent", True)
    assert removed["changes"]["ensure"]["new"] == "absent" and writes == [
        "old",
        "HTTP/web",
    ]


OU = r"""
function Get-ADOrganizationalUnit($SearchScope,$SearchBase,$LDAPFilter) {
    if ($SearchScope -ne 'OneLevel' -or $SearchBase -ne 'DC=test' -or $LDAPFilter -ne '(name=R\2aD)') {throw 'scope'}
    [pscustomobject]@{Name='R*D';ObjectGUID='id';DistinguishedName='OU=R*D,DC=test';Description='old';ProtectedFromAccidentalDeletion=$true}
}
function New-ADOrganizationalUnit($Name,$Path,$ProtectedFromAccidentalDeletion) {
    $script:writes+=@($Name,$Path,$ProtectedFromAccidentalDeletion)
}
function Set-ADOrganizationalUnit($Identity,$Clear,$ProtectedFromAccidentalDeletion) {
    $script:writes+=@($Identity,$Clear,$ProtectedFromAccidentalDeletion)
}
function Remove-ADOrganizationalUnit($Identity) { $script:writes+=$Identity }
"""


def test_ou_scoped_lifecycle():
    from saltext.ad.resources import organizational_unit as resource

    assert resource.KEYS == ("name", "path")
    slug = "organizational_unit"
    keys = {"name": "R*D", "path": "DC=test"}
    created, writes = invoke(
        slug,
        keys,
        OU.replace("[pscustomobject]", "return; [pscustomobject]"),
        apply=True,
    )
    assert created["current"] is None and writes == ["R*D", "DC=test", True]
    settings = dict(keys, description="", protected_from_accidental_deletion=False)
    plan, writes = invoke(slug, settings, OU)
    assert not writes and plan["changes"]["description"] == {"old": "old", "new": ""}
    assert invoke(slug, settings, OU, apply=True) == (
        plan,
        ["id", "description", False],
    )
    updated = OU.replace("'old'", "$null").replace("$true", "$false")
    repeat, writes = invoke(slug, settings, updated, apply=True)
    assert repeat["changes"] == {} and not writes
    failure, writes = invoke(slug, keys, OU, "absent", True)
    assert "error" in failure and not writes
    assert invoke(slug, keys, updated, "absent", True)[1] == ["id"]


GROUP = """
function Get-ADGroup($LDAPFilter) {
    if ($LDAPFilter -ne '(sAMAccountName=ops)') {throw 'filter'}
    [pscustomobject]@{SamAccountName='ops';Name='Ops';ObjectGUID='id';DistinguishedName='CN=Ops,DC=test';
        GroupScope='Global';GroupCategory='Security';info='before';Members=@('CN=Alice,DC=test')}
}
function Get-ADGroupMember { [pscustomobject]@{SamAccountName='alice';SID='S-1-5-21-1-2-3-1001'} }
function Add-ADGroupMember($Identity,$Members) { $script:writes+='add:'+$Members[0] }
function Remove-ADGroupMember($Identity,$Members) { $script:writes+='remove:'+$Members[0] }
function New-ADGroup($Name,$GroupScope,$GroupCategory) {
    $script:writes+=@($Name,$GroupScope,$GroupCategory); [pscustomobject]@{ObjectGUID='id'}
}
function Remove-ADGroup($Identity) { $script:writes+=$Identity }
function Set-ADGroup($GroupScope,$Replace,$Add,$Remove) {
    if ($Add) { $script:writes+='add:'+$Add.member[0] }
    if ($Remove) { $script:writes+='remove:'+$Remove.member[0] }
    if ($GroupScope) { $script:writes+=$GroupScope }
    if ($Replace) { $script:writes+=$Replace.info }
}
function Move-ADObject($TargetPath) { $script:writes+=$TargetPath }
function Rename-ADObject($NewName) { $script:writes+=$NewName }
"""


def test_group_metadata():
    from saltext.ad.resources import group

    assert group.KEYS == ("group_name",)
    keys = {"group_name": "ops"}
    created, writes = invoke(
        "group",
        keys,
        GROUP.replace("[pscustomobject]", "return; [pscustomobject]", 1),
        apply=True,
    )
    assert created["changes"]["ensure"]["new"] == "present" and writes == [
        "ops",
        "Global",
        "Security",
    ]
    settings = dict(
        keys,
        group_scope="DomainLocal",
        notes="updated",
        common_name="Team",
        path="OU=IT,DC=test",
    )
    plan, writes = invoke("group", settings, GROUP)
    assert not writes and plan["changes"]["path"]["old"] == "DC=test"
    applied, writes = invoke("group", settings, GROUP, apply=True)
    assert applied == plan and sorted(writes) == sorted(
        ["Universal", "DomainLocal", "updated", "Team", "OU=IT,DC=test"]
    )
    assert writes.index("Universal") < writes.index("DomainLocal")
    assert invoke("group", keys, GROUP, "absent", True)[1] == ["id"]


@pytest.mark.parametrize(
    "invalid",
    [
        {"members": [], "members_to_include": ["a"]},
        {"members_to_include": ["A"], "members_to_exclude": ["a"]},
        {"members": ["A", "a"]},
    ],
)
def test_group_validation(invalid):
    from saltext.ad.resources import group

    with pytest.raises(ValueError):
        group.validate(dict(group.EXAMPLE, **invalid), "present")


@pytest.mark.parametrize("restore", [False, True])
def test_group_conflicting_aliases_before_writes(restore):
    settings = dict(
        group_name="ops",
        notes="after",
        members_to_include=["alice"],
        members_to_exclude=[r"DOMAIN\alice"],
        restore_from_recycle_bin=restore,
    )
    mocks = GROUP.replace("'CN=Alice,DC=test'", "") + """
function Get-ADGroupMember {}
function Mock-Sid { 'S-1-5-21-1-2-3-1001' }
function Get-ADObject($LDAPFilter,[switch]$IncludeDeletedObjects) {
    if ($IncludeDeletedObjects) { return [pscustomobject]@{ObjectGUID='id'} }
    if ($LDAPFilter -ne '(sAMAccountName=alice)') { throw 'filter' }
    [pscustomobject]@{SamAccountName='alice';ObjectSID='S-1-5-21-1-2-3-1001'}
}
function Restore-ADObject { $script:writes+='restore' }
"""
    if restore:
        mocks = mocks.replace(
            "[pscustomobject]", "if (!$script:writes.Count) {return}; [pscustomobject]", 1
        )
    result, writes = invoke("group", settings, mocks, apply=True)
    assert writes == []
    assert result == {"error": "Duplicate or conflicting membership"}


def test_group_members():
    keys = {"group_name": "ops"}
    settings = dict(keys, members_to_include=["bob"], members_to_exclude=["alice"])
    fixture = (
        GROUP
        + """
function Get-ADObject($LDAPFilter) {
    if ($LDAPFilter -ne '(sAMAccountName=bob)') {throw 'filter'}
    [pscustomobject]@{SamAccountName='bob';ObjectSID='S-1-5-21-1-2-3-1000'}
}
"""
    )
    plan, writes = invoke("group", settings, fixture)
    assert (
        plan["changes"]["members"] == {"old": ["alice"], "new": ["bob"]} and not writes
    )
    assert invoke("group", settings, fixture, apply=True) == (
        plan,
        ["add:<SID=S-1-5-21-1-2-3-1000>", "remove:<SID=S-1-5-21-1-2-3-1001>"],
    )
    repeat, writes = invoke(
        "group", settings, GROUP.replace("alice", "BOB"), apply=True
    )
    assert not repeat["changes"] and not writes
    cleared, writes = invoke("group", dict(keys, members=[]), GROUP, apply=True)
    assert cleared["changes"]["members"]["new"] == [] and writes == [
        "remove:<SID=S-1-5-21-1-2-3-1001>"
    ]
    dn = dict(
        keys, members=["CN=Alice,DC=test"], membership_attribute="DistinguishedName"
    )
    assert invoke("group", dn, GROUP)[0]["changes"] == {}


@pytest.mark.parametrize(
    "slug,keys,fixture",
    [
        ("group", {"group_name": "ops"}, GROUP),
        ("organizational_unit", {"name": "R*D", "path": "DC=test"}, OU),
    ],
)
def test_restore_unique_deleted_object(slug, keys, fixture):
    settings = dict(keys, restore_from_recycle_bin=True)
    mocks = """
function Get-ADObject([switch]$IncludeDeletedObjects) {
    if (!$IncludeDeletedObjects) { throw 'not deleted' }
    [pscustomobject]@{ObjectGUID='id'}
}
function Restore-ADObject($Identity) { $script:writes+=$Identity }
""" + fixture.replace(
        "[pscustomobject]", "if (!$script:writes.Count) {return}; [pscustomobject]", 1
    )
    plan, writes = invoke(slug, settings, mocks)
    assert plan["changes"]["ensure"]["new"] == "present" and not writes
    assert invoke(slug, settings, mocks, apply=True) == (plan, ["id"])
    ambiguous = mocks.replace(
        "[pscustomobject]", "[pscustomobject]@{ObjectGUID='other'}; [pscustomobject]", 1
    )
    failure, writes = invoke(slug, settings, ambiguous, apply=True)
    assert "error" in failure and not writes


@pytest.mark.parametrize(
    "slug,mocks,expected",
    [
        ("group", GROUP, "group_name"),
        ("organizational_unit", OU, "name"),
        (
            "object_enabled_state",
            "function Get-ADComputer { [pscustomobject]@{ObjectGUID='id'; Enabled=$false} }",
            "identity",
        ),
        ("service_principal_name", SPN, "service_principal_name"),
    ],
)
def test_get_contract(slug, mocks, expected):
    from importlib import import_module

    from saltext.ad import engine

    resource = import_module("saltext.ad.resources." + slug)
    engine.validate(resource, resource.EXAMPLE, "present")
    keys = {key: resource.EXAMPLE[key] for key in resource.KEYS}
    if slug == "organizational_unit":
        keys.update(name="R*D", path="DC=test")
    if slug == "service_principal_name":
        keys[slug] = "HTTP/web"
    engine.validate(resource, keys, "get")
    with pytest.raises(engine.Invalid):
        engine.validate(resource, dict(keys, credential=None), "get")
    keys["credential"] = {"username": "test", "password": "synthetic-marker"}
    read, writes = invoke(slug, keys, mocks, "get")
    assert read["current"][expected] == keys[expected] and not writes
    assert "synthetic-marker" not in json.dumps(read) and not read["changes"]
