"""ADUser provider, isolated from Active Directory and real credentials."""

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from saltext.ad import engine
from saltext.ad.resources import user

GUID = "12345678-1000-2000-3000-000000000001"
ROW = dict(
    SamAccountName="ada",
    Name="old",
    DistinguishedName="CN=old,DC=test",
    ObjectGUID=GUID,
    ObjectClass="user",
    pwdLastSet=123,
    Enabled=True,
)
BASE = dict(user.EXAMPLE, domain_controller="dc.example.test")
MOCK = r"""
$ErrorActionPreference='Stop'
$data = ConvertFrom-Json ([Console]::In.ReadToEnd())
$PSModuleAutoLoadingPreference='None'
function Import-Module {}
function Secure($value) { 'secured' }
function Has($key) { $null -ne $s.PSObject.Properties[$key] }
function Get-ADDomain { @{DNSRoot='example.test'} }
function Get-ADUser($LDAPFilter,$Server,$Properties) {
    if ($Server -ne 'dc.example.test' -or $LDAPFilter -ne '(sAMAccountName=ada)') {throw 'scope'}
    if ($restored) { $case.restored } elseif ($case.row) { $case.row }
}
function New-ADUser {
    [CmdletBinding()]param($Name,$SamAccountName,$OtherAttributes,$Server,$AccountPassword,$Enabled,$Path)
    $writes.Add(@{create=$Name;sam=$SamAccountName;attrs=$OtherAttributes})
    if ($case.warn) { Write-Warning 'Password could not be set' }
}
function Set-ADUser($Identity,$Replace,$Clear,$Add,$Remove) {
    $write=@{set=$Identity;replace=$Replace;clear=$Clear}
    if ($Add) { $write.add=$Add }
    if ($Remove) { $write.remove=$Remove }
    $writes.Add($write)
}
function Rename-ADObject($Identity,$NewName) { $writes.Add(@{rename=$Identity;cn=$NewName}) }
function Get-ADRootDSE { @{schemaNamingContext='CN=Schema,DC=test'} }
function Get-ADObject($LDAPFilter,[switch]$IncludeDeletedObjects,$SearchBase) {
    if ($SearchBase -eq 'CN=Schema,DC=test') {
        if ($LDAPFilter -notmatch 'lDAPDisplayName=([a-zA-Z]+)') {throw 'bad filter'}
        $attr=$Matches[1]
        if ($attr -eq 'extensionAttribute') { return }
        return @{lDAPDisplayName=$attr; isSingleValued=($attr -eq 'employeeType');
            attributeSyntax='2.5.5.12'; rangeUpper=32; searchFlags=$case.searchFlags}
    }
    if (!$IncludeDeletedObjects -or $LDAPFilter -notmatch 'sAMAccountName=ada') {throw 'filter'}
    if ($case.deleted) { $case.deleted }
}
function Restore-ADObject($Identity,$TargetPath) {
    $writes.Add(@{restore=$Identity;path=$TargetPath})
    if ($case.fail) {throw 'refused'}
    $script:restored=$true
}
function Set-ADAccountPassword($Identity,$Server,$NewPassword,$AuthType,[switch]$Reset) {
    $writes.Add(@{reset=$Identity;server=$Server;auth=$AuthType;ok=($Reset -and $NewPassword -eq 'secured')})
    if ($case.fail) {throw 'refused'}
}
$provider=[scriptblock]::Create($data.body)
foreach ($case in $data.cases) {
    $restored=$false
    $writes=[Collections.Generic.List[object]]::new()
    $s=$case.settings
    $ensure=$case.ensure
    $apply=$case.apply
    try { $result=& $provider } catch { $result=@{error=$_.Exception.Message} }
    ConvertTo-Json -Compress -Depth 10 -InputObject @{result=$result;writes=$writes}
}
"""


def check(*cases):
    exe = shutil.which("powershell.exe")
    if not exe:
        pytest.skip("Windows PowerShell required")
    body = Path(user.__file__).with_suffix(".ps1").read_text(encoding="utf-8")
    output = subprocess.run(
        [
            exe,
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            base64.b64encode(MOCK.encode("utf-16le")).decode(),
        ],
        input=json.dumps(dict(body=body, cases=cases)),
        capture_output=True,
        check=True,
        text=True,
        errors="replace",
        timeout=30,
    ).stdout
    assert "marker" not in output
    return [json.loads(line) for line in output.splitlines()]


def case(row=ROW, **settings):
    return dict(row=row, settings=dict(BASE, **settings), ensure="present", apply=True)


def test_custom_attributes_delta():
    names = ["employeeType", "otherTelephone", "roomNumber"]
    row = dict(
        ROW,
        allowedAttributes=names,
        allowedAttributesEffective=names,
        employeeType="Staff",
        otherTelephone=["1", "2"],
        roomNumber=["100"],
    )
    request = case(
        row,
        attributes={"employeeType": "Lab"},
        attributes_to_include={"otherTelephone": ["2", "3"]},
        attributes_to_exclude={"otherTelephone": ["1", "9"]},
        attributes_to_clear=["roomNumber"],
    )
    preview, applied, noop, read = check(
        dict(request, apply=False),
        request,
        dict(
            request,
            row=dict(row, employeeType="Lab", otherTelephone=["3", "2"], roomNumber=[]),
        ),
        dict(case(row, attribute_names=names), ensure="get", apply=False),
    )
    assert preview["writes"] == []
    assert preview["result"]["changes"] == applied["result"]["changes"]
    assert applied["writes"] == [
        dict(
            set=GUID,
            replace={"employeeType": "Lab"},
            add={"otherTelephone": ["3"]},
            remove={"otherTelephone": ["1"]},
            clear=["roomNumber"],
        )
    ]
    assert noop["writes"] == [] and noop["result"]["changes"] == {}
    assert read["result"]["current"]["attributes"]["roomNumber"] == ["100"]


def test_ldap_schema_rejection_no_writes():
    row = dict(ROW, allowedAttributes=["employeeType"], allowedAttributesEffective=[])
    req = case(row, attributes={"employeeType": "Staff"})
    results = check(
        req,
        dict(req, searchFlags=128),
        case(row, attributes={"employeeType": ["Staff"]}),
        case(row, attributes={"employeeType": "x" * 33}),
    )
    assert [r["result"]["error"] for r in results] == [
        "LDAP attribute not writable",
        "Unsupported LDAP schema",
        "Single-valued LDAP attribute",
        "LDAP value outside schema range",
    ]
    assert all(not r["writes"] for r in results)


def test_restore_and_reconcile():
    opts = dict(
        case(
            None,
            restore_from_recycle_bin=True,
            common_name="Ada",
            path="DC=test",
            description="profile",
            password="marker",
        ),
        deleted=[
            dict(ROW, isDeleted=True, whenChanged=2),
            dict(ROW, isDeleted=True, whenChanged=1, ObjectGUID="older"),
        ],
        restored=ROW,
    )
    plan, applied, repeat, create, fail, wrong, ambiguous = check(
        dict(opts, apply=False),
        opts,
        dict(opts, row=dict(ROW, Name="Ada", Description="profile")),
        dict(opts, deleted=[]),
        dict(opts, fail=True),
        dict(opts, restored=dict(ROW, ObjectGUID="other")),
        dict(opts, deleted=[opts["deleted"][0]] * 2),
    )
    assert not plan["writes"] and plan["result"] == applied["result"]
    assert plan["result"]["changes"]["restore_from_recycle_bin"]["new"] == GUID
    assert applied["writes"] == [
        dict(restore=GUID, path="DC=test"),
        dict(set=GUID, replace={"Description": "profile"}, clear=None),
        dict(rename=GUID, cn="Ada"),
    ]
    assert repeat["writes"] == [] and repeat["result"]["changes"] == {}
    assert (
        create["writes"][0]["create"] == "Ada" and create["writes"][0]["sam"] == "ada"
    )
    for result in (fail, wrong, ambiguous):
        assert "error" in result["result"]
        assert len(result["writes"]) == (0 if result is ambiguous else 1)


def test_thumbnail(tmp_path):
    import hashlib

    data = b"\xff\xd8\xfftest\xff\xd9"
    image = tmp_path / "ada.jpg"
    image.write_bytes(data)
    encoded = base64.b64encode(data).decode()
    photo = dict(ROW, thumbnailPhoto=list(data), cn="real")
    get, plan, apply, repeat, clear, empty = check(
        dict(case(photo), ensure="get", apply=False),
        dict(case(thumbnail_photo=str(image)), apply=False),
        case(thumbnail_photo=str(image)),
        case(photo, thumbnail_photo=encoded),
        case(photo, thumbnail_photo=""),
        case(thumbnail_photo=""),
    )
    current = get["result"]["current"]
    assert current["thumbnail_photo"] == encoded and current["common_name"] == "real"
    assert (
        current["thumbnail_photo_md5"]
        == hashlib.md5(data, usedforsecurity=False).hexdigest().upper()
    )
    assert current["thumbnail_photo_hash"] == hashlib.sha256(data).hexdigest().upper()
    assert not plan["writes"] and plan["result"] == apply["result"]
    assert apply["writes"][0]["replace"]["thumbnailPhoto"] == list(data)
    assert clear["writes"][0]["clear"] == ["thumbnailPhoto"]
    assert encoded not in json.dumps(clear)
    for result in (repeat, empty):
        assert result["writes"] == [] and result["result"]["changes"] == {}


def test_thumbnail_contract():
    engine.validate(user, dict(BASE, thumbnail_photo=r"C:\Images\ada.jpg"), "present")
    for path in (
        r"\\server\share\ada.jpg",
        "ada.jpg",
        r"C:\file:stream.jpg",
        r"C:\file.txt",
        "%%%",
    ):
        with pytest.raises(engine.Invalid):
            engine.validate(user, dict(BASE, thumbnail_photo=path), "present")


ROTATE = dict(
    password="marker",
    password_never_resets=False,
    password_authentication="Negotiate",
    expected_object_guid=GUID,
    expected_pwd_last_set="123",
)


def test_guarded_reset():
    opts = case(**ROTATE)
    get, plan, apply, repeat, fail, changed, stale, missing, default = check(
        dict(case(), ensure="get", apply=False),
        dict(opts, apply=False),
        opts,
        dict(opts, row=dict(ROW, pwdLastSet=124)),
        dict(opts, fail=True),
        dict(opts, row=dict(ROW, ObjectGUID="other")),
        dict(opts, row=dict(ROW, pwdLastSet=0)),
        dict(opts, row=None),
        case(password="marker"),
    )
    assert get["result"]["current"]["pwd_last_set"] == "123"
    assert get["result"]["current"]["object_guid"] == GUID
    assert plan["result"] == apply["result"] and not plan["writes"]
    assert plan["result"]["changes"] == {"password_reset": {"old": False, "new": True}}
    assert apply["writes"] == [
        dict(reset=GUID, auth="Negotiate", server=BASE["domain_controller"], ok=True)
    ]
    assert fail["writes"] == apply["writes"] and "error" in fail["result"]
    for result in (repeat, default):
        assert result["writes"] == [] and result["result"]["changes"] == {}
    for result in (changed, stale, missing):
        assert result["writes"] == [] and "error" in result["result"]


def test_reset_contract():
    engine.validate(user, dict(BASE, **ROTATE), "present")
    for key in (
        "password",
        "expected_object_guid",
        "expected_pwd_last_set",
        "domain_controller",
        "password_never_resets",
    ):
        settings = dict(BASE, **ROTATE)
        del settings[key]
        with pytest.raises(engine.Invalid):
            engine.validate(user, settings, "present")
    for bad in (
        dict(expected_pwd_last_set="0"),
        dict(expected_pwd_last_set="oops"),
        dict(restore_from_recycle_bin=True),
        dict(password_never_resets=True),
        dict(password_authentication="Basic"),
        dict(expected_object_guid="ada"),
    ):
        with pytest.raises(engine.Invalid):
            engine.validate(user, {**BASE, **ROTATE, **bad}, "present")


def test_reset_readback_no_retry(monkeypatch):
    calls = []
    opts = case(**ROTATE)
    plan, applied, repeat = check(
        dict(opts, apply=False),
        opts,
        dict(opts, row=dict(ROW, pwdLastSet=124), apply=False),
    )
    replies = iter([plan, applied, plan, plan, applied, repeat, repeat])

    def invoke(slug, payload):
        calls.append(payload["apply"])
        assert payload["settings"]["password"] == "marker"
        return next(replies)["result"]

    monkeypatch.setattr(engine, "invoke", invoke)
    settings = {**BASE, **ROTATE, "password": "accounts:ada"}
    args = ("user", user, settings, "present", False, lambda path: "marker")
    with pytest.raises(engine.Failure):
        engine.execute(*args)
    assert calls == [False, True, False]
    assert engine.execute(*args)["changes"] == applied["result"]["changes"]
    assert engine.execute(*args)["changes"] == {}
    assert calls[3:] == [False, True, False, False]
    assert settings["password"] == "accounts:ada"


def test_creation_warning_is_not_success():
    (result,) = check(dict(case(None, password="marker"), warn=True))
    assert "error" in result["result"] and len(result["writes"]) == 1
