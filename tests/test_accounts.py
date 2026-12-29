"""Offline account contracts and Windows PowerShell provider tests."""

import base64
import importlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

CASES = [
    ("user", "ADUser", {"user_name": "ada", "domain_name": "example.test"}),
    ("computer", "ADComputer", {"computer_name": "node"}),
    (
        "managed_service_account",
        "ADServiceAccount",
        {"service_account_name": "svc", "account_type": "Group"},
    ),
]


@pytest.mark.parametrize("slug,noun,settings", CASES)
def test_contract(slug, noun, settings):
    resource = importlib.import_module("saltext.ad.resources." + slug)
    assert resource.ABSENT and "credential" in resource.SECRETS
    assert set(resource.KEYS) <= settings.keys()
    resource.validate(settings, "present")
    resource.validate(resource.EXAMPLE, "present")
    with pytest.raises(ValueError):
        resource.validate({**settings, resource.KEYS[0]: "*"}, "absent")
    invalid = {
        "user": {"change_password_at_logon": True, "password_never_expires": True},
        "computer": {"service_principal_names": ["HTTP/a", "http/A"]},
        "managed_service_account": {
            "account_type": "Standalone",
            "managed_password_principals": [],
        },
    }
    with pytest.raises(ValueError):
        resource.validate({**settings, **invalid[slug]}, "present")


PS = shutil.which("powershell.exe")
MOCK = r"""
$ErrorActionPreference = 'Stop'
$null = ConvertFrom-Json '{}'
$PSModuleAutoLoadingPreference = 'None'
function Import-Module {}
function Has($key) { $null -ne $s.PSObject.Properties[$key] }
function Secure($value) { 'secured' }
function Get-ADObject($Identity,$LDAPFilter,$Properties,[switch]$IncludeDeletedObjects) {
    if ($IncludeDeletedObjects) { if ($case.deleted) { $case.deleted }; return }
    if ($Properties -and (@($Properties | Where-Object { $_ -eq 'objectSid' })).Count -gt 1) { throw 'Duplicate property' }
    if ($case.principal) { $case.principal; return }
    @{SamAccountName='x'}
}
function Restore-ADObject($Identity,$TargetPath,$Confirm) {
    $writes.Add(@{op='restore';id=$Identity;path=$TargetPath})
    $case.row = $case.after
}
function Get-ADDomain { @{DNSRoot='example.test'} }
function Get-NOUN($LDAPFilter,$Properties,$Server,$Identity) {
    if ($case.denied) { throw 'denied' }
    if (!$Identity -and $LDAPFilter -ne ('(sAMAccountName=' + $case.sam + ')')) { throw 'selector' }
    if ($case.row) { $case.row }
}
function New-NOUN($Name,$SamAccountName,$Enabled,$AccountPassword,$DNSHostName,$RestrictToSingleComputer,$OtherAttributes,$PrincipalsAllowedToRetrieveManagedPassword,$TrustedForDelegation) {
    $writes.Add(@{op='create';name=$Name;sam=$SamAccountName;enabled=$Enabled;pw=$AccountPassword;dns=$DNSHostName;single=$RestrictToSingleComputer;members=$PrincipalsAllowedToRetrieveManagedPassword;trust=$TrustedForDelegation})
}
function Set-NOUN($Identity,$Replace,$Clear,$Enabled,$PrincipalsAllowedToRetrieveManagedPassword,$KerberosEncryptionType,$TrustedForDelegation) {
    $writes.Add(@{op='update';id=$Identity;replace=$Replace;clear=$Clear;enabled=$Enabled;members=$PrincipalsAllowedToRetrieveManagedPassword;types=$KerberosEncryptionType;trust=$TrustedForDelegation})
}
function Remove-NOUN($Identity,$Confirm) { $writes.Add(@{op='delete';id=$Identity}) }
function Move-ADObject($Identity,$TargetPath) { $writes.Add(@{op='move';id=$Identity;path=$TargetPath}) }
function Rename-ADObject($Identity,$NewName) { $writes.Add(@{op='rename';id=$Identity;name=$NewName}) }
$data = ConvertFrom-Json ([Console]::In.ReadToEnd())
$provider = [scriptblock]::Create($data.body)
foreach ($case in $data.cases) {
    $writes = [Collections.Generic.List[object]]::new()
    $s = $case.settings
    $ensure = $case.ensure
    $apply = $case.apply
    try { $result = & $provider } catch { $result = @{error=$_.Exception.Message} }
    ConvertTo-Json -Compress -Depth 10 -InputObject @{result=$result;writes=$writes}
}
"""


def check(slug, noun, cases, *, offline=False):
    if not PS:
        pytest.skip("Windows PowerShell required")
    body = (
        Path(__file__).parents[1] / "src/saltext/ad/resources" / (slug + ".ps1")
    ).read_text()
    if offline:
        start = body.find("function Write-JoinBlob")
        if start >= 0:
            stop = body.index("# End native boundary", start)
            body = (
                body[:start]
                + r"""
function Write-JoinBlob($stream,$domain) {
    $writes.Add(@{op='provision';domain=$domain})
    $bytes = [Text.Encoding]::Unicode.GetBytes('marker')
    $stream.Write($bytes,0,$bytes.Length)
    if ($case.fail) { throw 'native failure' }
    $case.row = $case.after
}
"""
                + body[stop:]
            )
        assert "NetProvisionComputerAccount" not in body and "djoin.exe" not in body
    script = base64.b64encode(MOCK.replace("NOUN", noun).encode("utf-16le")).decode()
    process = subprocess.run(
        [PS, "-NoProfile", "-NonInteractive", "-EncodedCommand", script],
        input=json.dumps({"body": body, "cases": cases}),
        capture_output=True,
        check=False,
        text=True,
        errors="replace",
        timeout=30,
    )
    assert process.returncode == 0, process.stderr
    assert "marker" not in process.stdout + process.stderr
    return [json.loads(line) for line in process.stdout.splitlines()]


@pytest.mark.parametrize("slug,noun,settings", CASES)
def test_lifecycle(slug, noun, settings):
    name = next(iter(settings.values()))
    sam = name if slug == "user" else name + "$"
    row = {
        "SamAccountName": sam,
        "Name": name,
        "DistinguishedName": "CN=a,DC=test",
        "ObjectGUID": "guid",
        "ObjectClass": {"user": "user", "computer": "computer"}.get(
            slug, "msDS-GroupManagedServiceAccount"
        ),
        "Description": "old",
        "Enabled": True,
        "pwdLastSet": 1,
        "KerberosEncryptionType": "AES256",
    }
    opts = {"settings": settings, "sam": sam, "ensure": "present", "apply": True}
    if slug == "user":
        opts["settings"] = dict(settings, password="marker")
    if slug == "computer":
        opts["settings"] = dict(settings, enabled_on_creation=False)
    drift = dict(
        opts,
        row=row,
        settings=dict(settings, description="new", path="OU=other,DC=test"),
    )
    plan, create, get, update, repeat, remove, missing, denied = check(
        slug,
        noun,
        [
            dict(opts, apply=False),
            opts,
            dict(opts, row=row, ensure="get"),
            drift,
            dict(
                drift,
                row=dict(
                    row,
                    Description="new",
                    DistinguishedName=r"CN=a\,b,OU=other,DC=test",
                ),
            ),
            dict(opts, row=row, ensure="absent"),
            dict(opts, ensure="absent"),
            dict(opts, denied=True),
        ],
    )
    assert plan["result"] == create["result"] and not plan["writes"]
    assert plan["result"]["changes"]["ensure"]["new"] == "present"
    assert len(create["writes"]) == 1
    made = create["writes"][0]
    assert made["sam"] == sam and made["name"] == name
    if slug == "user":
        assert made["pw"] == "secured"
    elif slug == "computer":
        assert made["enabled"] is False
    else:
        assert made["dns"] == "svc.example.test"
    assert get["result"]["current"]["description"] == "old" and not get["writes"]
    assert update["result"]["changes"]["description"] == {"old": "old", "new": "new"}
    assert [w["op"] for w in update["writes"]] == ["update", "move"]
    assert all(w["id"] == "guid" for w in update["writes"])
    assert not repeat["result"]["changes"] and not repeat["writes"]
    assert remove["writes"] == [{"op": "delete", "id": "guid"}]
    assert missing == {"result": {"current": None, "changes": {}}, "writes": []}
    assert denied == {"result": {"error": "denied"}, "writes": []}


@pytest.mark.parametrize("slug,noun,settings", CASES)
def test_managed_fields(slug, noun, settings):
    sam = next(iter(settings.values())) + ("" if slug == "user" else "$")
    row = {
        "SamAccountName": sam,
        "Name": "x",
        "DistinguishedName": "CN=x,DC=test",
        "ObjectGUID": "guid",
        "ObjectClass": {"user": "user", "computer": "computer"}.get(
            slug, "msDS-GroupManagedServiceAccount"
        ),
        "Description": "old",
        "Enabled": True,
        "pwdLastSet": 1,
        "KerberosEncryptionType": "AES256",
        "ServicePrincipalName": ["HTTP/b", "HTTP/a"],
        "ProxyAddresses": ["SMTP:a"],
        "PrincipalsAllowedToRetrieveManagedPassword": ["CN=x,DC=test"],
    }
    opts = {
        "settings": settings,
        "sam": sam,
        "ensure": "present",
        "apply": True,
        "row": row,
    }
    desired = dict(settings, description="")
    if slug != "managed_service_account":
        desired.update(service_principal_names=["http/A", "HTTP/b"])
    else:
        desired.update(
            kerberos_encryption_type=["AES128", "AES256"],
            managed_password_principals=[],
            membership_attribute="DistinguishedName",
        )
    if slug != "computer":
        desired.update(enabled=False, common_name="new")
    if slug == "user":
        desired.update(
            password="marker", proxy_addresses=["smtp:a"], thumbnail_photo="YWJj"
        )
    result, repeat = check(
        slug,
        noun,
        [
            dict(opts, settings=desired),
            dict(
                opts,
                settings=dict(
                    settings,
                    **(
                        {"enabled_on_creation": False}
                        if slug == "computer"
                        else {"enabled": True}
                    ),
                ),
            ),
        ],
    )
    assert repeat["writes"] == [] and repeat["result"]["changes"] == {}
    changes = result["result"]["changes"]
    assert "service_principal_names" not in changes
    write = result["writes"][0]
    assert [key.lower() for key in write["clear"]] == ["description"]
    if slug != "computer":
        assert write["enabled"] is False and result["writes"][1]["op"] == "rename"
    if slug == "user":
        assert write["replace"]["ProxyAddresses"] == ["smtp:a"]
        assert "thumbnail_photo_hash" in changes and "YWJj" not in json.dumps(changes)
    elif slug == "managed_service_account":
        assert (
            changes["managed_password_principals"]["new"] == []
            and write["members"] is None
        )
        assert write["types"] == ["AES128", "AES256"]


def test_user_creation_only_controls():
    slug, noun, settings = CASES[0]
    opts = {"settings": settings, "sam": "ada", "ensure": "present", "apply": True}
    row = {
        "SamAccountName": "ada",
        "Name": "ada",
        "DistinguishedName": "CN=ada,DC=test",
        "ObjectGUID": "guid",
        "ObjectClass": "user",
        "pwdLastSet": 1,
        "Enabled": True,
    }
    existing, bad, unsafe, default = check(
        slug,
        noun,
        [
            dict(
                opts,
                row=row,
                settings=dict(
                    settings, password="marker", change_password_at_logon=True
                ),
            ),
            dict(
                opts,
                settings=dict(
                    settings, password={"username": "marker", "password": "marker"}
                ),
            ),
            dict(opts, settings=dict(settings, enabled=True)),
            opts,
        ],
    )
    assert existing["result"]["changes"] == {} and existing["writes"] == []
    for failure in (bad, unsafe):
        assert "error" in failure["result"] and not failure["writes"]
    assert default["writes"][0]["enabled"] is False


def test_service_type_guard():
    slug, noun, settings = CASES[2]
    opts = {"settings": settings, "sam": "svc$", "ensure": "present", "apply": True}
    row = {
        "SamAccountName": "svc$",
        "Name": "svc",
        "DistinguishedName": "CN=svc,DC=test",
        "ObjectGUID": "guid",
        "ObjectClass": "msDS-ManagedServiceAccount",
    }
    conflict, standalone = check(
        slug,
        noun,
        [
            dict(opts, row=row),
            dict(opts, settings=dict(settings, account_type="Standalone")),
        ],
    )
    assert "error" in conflict["result"] and conflict["writes"] == []
    assert standalone["writes"][0]["single"] is True


@pytest.mark.parametrize(
    "extra",
    [
        {
            "membership_attribute": "ObjectGUID",
            "managed_password_principals": ["not-a-guid"],
        },
        {"membership_attribute": "ObjectSid", "managed_password_principals": ["group"]},
        {
            "membership_attribute": "DistinguishedName",
            "managed_password_principals": ["group"],
        },
        {"managed_password_principals": ["CN=group,DC=test"]},
        {"kerberos_encryption_type": ["None", "AES256"]},
    ],
)
def test_reject_inconsistent_principals(extra):
    from saltext.ad.resources import managed_service_account as msa

    with pytest.raises(ValueError):
        msa.validate({**msa.EXAMPLE, **extra}, "present")


NODE = {
    "SamAccountName": "node$",
    "ObjectGUID": "6b773530-9095-48a8-86e2-b32e155c4525",
    "ObjectClass": "computer",
    "DistinguishedName": "CN=node,DC=test",
    "SID": "S-1-5-21-1-2-3-1000",
    "ServicePrincipalNames": ["HTTP/a"],
}
BASE = dict(
    settings={"computer_name": "node"}, sam="node$", ensure="present", apply=True
)


def test_restore_and_reconcile():
    dead = dict(NODE, isDeleted=True, **{"msDS-LastKnownRDN": "node"})
    opts = dict(
        BASE,
        settings=dict(
            BASE["settings"],
            restore_from_recycle_bin=True,
            location="rack",
            service_principal_names=[],
        ),
        deleted=dead,
        after=NODE,
        row=None,
    )
    plan, applied, missing, ambiguous, wrong, repeat = check(
        *CASES[1][:2],
        [
            dict(opts, apply=False),
            opts,
            dict(opts, deleted=None),
            dict(opts, deleted=[dead, dead]),
            dict(opts, after=dict(NODE, ObjectGUID="other")),
            dict(opts, row=dict(NODE, Location="rack", ServicePrincipalNames=[])),
        ],
    )
    assert plan["result"] == applied["result"] and not plan["writes"]
    assert (
        plan["result"]["changes"]["restore_from_recycle_bin"]["new"]
        == NODE["ObjectGUID"]
    )
    assert [w["op"] for w in applied["writes"]] == ["restore", "update"]
    assert applied["writes"][1]["clear"] == ["servicePrincipalName"]
    assert missing["writes"][0]["op"] == "create"
    assert "error" in ambiguous["result"] and not ambiguous["writes"]
    assert "error" in wrong["result"] and len(wrong["writes"]) == 1
    assert not repeat["writes"] and not repeat["result"]["changes"]


def test_computer_selectors_manager():
    contact = dict(
        ObjectClass="group", DistinguishedName="CN=Ops,DC=test", SamAccountName="ops"
    )
    for key in ("SID", "ObjectGUID", "DistinguishedName"):
        opts = dict(
            BASE,
            row=NODE,
            principal=contact,
            settings=dict(
                computer_name=NODE[key], computer_name_format=key, manager="ops"
            ),
        )
        update, repeat, missing, conflict = check(
            *CASES[1][:2],
            [
                opts,
                dict(opts, row=dict(NODE, ManagedBy=contact["DistinguishedName"])),
                dict(opts, row=None),
                dict(opts, principal=[contact, contact]),
            ],
        )
        assert update["writes"][0]["replace"] == {
            "managedBy": contact["DistinguishedName"]
        }
        assert repeat["result"]["current"]["service_principal_names"] == ["HTTP/a"]
        assert not repeat["writes"]
        for rejected in (missing, conflict):
            assert "error" in rejected["result"] and not rejected["writes"]


@pytest.mark.parametrize(
    "bad",
    [
        r"\\host\share\node",
        r"C:\dir\..\node",
        r"C:\dir\CON.txt",
        r"C:\node",
        r"C:\dir\node:secret",
        "relative",
        r"C:\dir\node.",
    ],
)
def test_request_file_validation(bad):
    from saltext.ad.resources import computer
    from saltext.ad import engine

    settings = dict(computer.EXAMPLE, request_file=r"C:\private\node.txt")
    engine.validate(computer, settings, "present")
    for extra in (
        {"request_file": bad},
        {"credential": "ad:pw"},
        {"computer_name": "-bad"},
    ):
        with pytest.raises(engine.Invalid):
            engine.validate(computer, dict(settings, **extra), "present")


def test_offline_provision(tmp_path):
    if not PS:
        pytest.skip("Windows PowerShell required")
    private = tmp_path / "private"
    private.mkdir()
    subprocess.run(
        [
            PS,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r"""
$ErrorActionPreference='Stop'
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl','Allow'))
[IO.Directory]::SetAccessControl([Console]::In.ReadToEnd(),$acl)
""",
        ],
        input=str(private),
        text=True,
        check=True,
    )
    target = private / "node.txt"
    opts = dict(
        BASE,
        row=None,
        after=NODE,
        settings=dict(
            BASE["settings"],
            request_file=str(target),
            location="rack",
            enabled_on_creation=False,
        ),
    )

    def invoke(*cases):
        return check(*CASES[1][:2], cases, offline=True)

    unsafe_path = tmp_path / "outside.txt"
    unsafe, plan, lost = invoke(
        dict(opts, settings=dict(opts["settings"], request_file=str(unsafe_path))),
        dict(opts, apply=False),
        dict(opts, row=NODE),
    )
    assert (
        "error" in unsafe["result"]
        and not unsafe["writes"]
        and not unsafe_path.exists()
    )
    assert not list(private.iterdir()) and not plan["writes"]
    assert plan["result"]["changes"]["request_file"]["new"] is True
    assert "error" in lost["result"] and not lost["writes"]
    target.write_bytes(b"existing")
    (conflict,) = invoke(opts)
    assert "error" in conflict["result"] and not conflict["writes"]
    assert target.read_bytes() == b"existing"
    target.unlink()
    done, again, stale, deleted = invoke(
        opts,
        dict(opts, row=dict(NODE, Location="rack")),
        dict(opts, row=dict(NODE, ObjectGUID="other")),
        opts,
    )
    assert done["result"] == plan["result"]
    assert [w["op"] for w in done["writes"]] == ["provision", "update"]
    assert target.read_bytes() == "marker".encode("utf-16le")
    assert not again["writes"] and not again["result"]["changes"]
    for refused in (stale, deleted):
        assert "error" in refused["result"] and not refused["writes"]
    (renamed,) = invoke(
        dict(
            opts,
            row=dict(NODE, SamAccountName="other$"),
            settings=dict(opts["settings"], computer_name="other"),
            sam="other$",
        )
    )
    assert "error" in renamed["result"] and not renamed["writes"]
    target.rename(str(target) + ".pending")
    (recover,) = invoke(dict(opts, row=dict(NODE, Location="rack")))
    assert not recover["writes"] and recover["result"]["changes"]["request_file"]["new"]
    target.write_bytes(b"tampered")
    (altered,) = invoke(dict(opts, row=NODE))
    assert "error" in altered["result"] and not altered["writes"]
    other = private / "other.txt"
    interrupted = dict(
        opts, settings=dict(opts["settings"], request_file=str(other)), fail=True
    )
    failure, blocked = invoke(interrupted, interrupted)
    assert "error" in failure["result"] and len(failure["writes"]) == 1
    assert "error" in blocked["result"] and not blocked["writes"] and not other.exists()


@pytest.mark.parametrize(
    "attr", ["SamAccountName", "ObjectGUID", "ObjectSid", "DistinguishedName"]
)
def test_msa_principal_binding(attr):
    slug, noun, settings = CASES[2]
    principal = dict(NODE, ObjectSid=NODE["SID"])
    opts = dict(
        BASE,
        sam="svc$",
        principal=principal,
        settings=dict(
            settings,
            membership_attribute=attr,
            managed_password_principals=[principal[attr]],
            trusted_for_delegation=False,
        ),
    )
    row = dict(
        NODE,
        ObjectClass="msDS-GroupManagedServiceAccount",
        SamAccountName="svc$",
        ObjectGUID="svc-guid",
        TrustedForDelegation=True,
    )
    new, change, again, conflict = check(
        slug,
        noun,
        [
            opts,
            dict(opts, row=row),
            dict(
                opts,
                row=dict(
                    row,
                    TrustedForDelegation=False,
                    PrincipalsAllowedToRetrieveManagedPassword=[
                        principal["DistinguishedName"]
                    ],
                ),
            ),
            dict(opts, principal=[principal, principal]),
        ],
    )
    for result in (new, change):
        assert result["writes"][0]["members"] == [principal["DistinguishedName"]]
        assert result["writes"][0]["trust"] is False
    assert not again["writes"] and not again["result"]["changes"]
    assert "error" in conflict["result"] and not conflict["writes"]


def test_msa_recreate_requires_matching_id():
    slug, noun, settings = CASES[2]
    row = dict(NODE, ObjectClass="msDS-ManagedServiceAccount", SamAccountName="svc$")
    opts = dict(
        BASE,
        sam="svc$",
        row=row,
        settings=dict(settings, recreate_from_guid=NODE["ObjectGUID"]),
    )
    plan, replace, mismatch, again = check(
        slug,
        noun,
        [
            dict(opts, apply=False),
            opts,
            dict(opts, row=dict(row, ObjectGUID="wrong")),
            dict(
                opts,
                row=dict(
                    row, ObjectClass="msDS-GroupManagedServiceAccount", ObjectGUID="new"
                ),
            ),
        ],
    )
    assert not plan["writes"] and plan["result"] == replace["result"]
    assert plan["result"]["changes"]["account_type"] == {
        "old": "Standalone",
        "new": "Group",
    }
    assert [w["op"] for w in replace["writes"]] == ["delete", "create"]
    assert "error" in mismatch["result"] and not mismatch["writes"]
    assert not again["writes"] and not again["result"]["changes"]
