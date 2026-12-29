"""Offline deployment checks; no AD module or native host discovery."""

import importlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "src/saltext/ad/resources"
DOMAIN = "domain"
DC = "domain_controller"
RODC = "read_only_domain_controller_account"
WAIT = "wait_for_domain"


def check(slug, **options):
    spec = importlib.import_module("saltext.ad.resources." + slug)
    assert not spec.ABSENT
    spec.validate(spec.EXAMPLE, "present")
    with pytest.raises(ValueError):
        spec.validate(dict(spec.EXAMPLE, **options), "present")


def test_domain_scope():
    check(DOMAIN, domain_type="TreeDomain")
    check(DOMAIN, parent_domain_name="example.test")
    check(
        DOMAIN,
        domain_name="a",
        parent_domain_name="example.test",
        forest_mode="Win2025",
    )
    check(DOMAIN, domain_name="evil:389")


BASE = {"domain_name": "example.test"}
DEPLOY = dict(
    BASE,
    allow_deployment=True,
    safe_mode_administrator_password="MARKER",
    credential={"username": "admin", "password": "MARKER"},
)


def probe(
    slug, settings, mocks="", apply=False, ensure="present", fails=False, expected_writes=0
):
    path = ROOT / (slug + ".ps1")
    assert path.is_file()
    exe = shutil.which("powershell.exe")
    if not exe:
        pytest.skip("Windows PowerShell required")
    cmd = (
        r"""
$ErrorActionPreference='Stop'
$s=ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
$PSModuleAutoLoadingPreference='None'
$global:writes=0
function Has($key){$null -ne $s.PSObject.Properties[$key]}
function Credential($value){'mock'}
function Secure($value){'secure'}
function Import-Module {}
function Test-Path {$false}
function Get-CimInstance {@{DomainRole=2;PartOfDomain=$false;Name='NODE'}}
function Install-ADDSForest {param($DomainName,[switch]$NoRebootOnCompletion,$SafeModeAdministratorPassword)
 if(!$NoRebootOnCompletion -or $DomainName -ne 'example.test' -or $SafeModeAdministratorPassword -ne 'secure'){throw 'args'}
 $global:writes++}
function Install-ADDSDomain {param($NewDomainName,$ParentDomainName,$Credential,$DomainType)
 if($NewDomainName -ne 'branch' -or $ParentDomainName -ne 'example.test' -or !$Credential -or $DomainType -ne 'ChildDomain'){throw 'args'}
 $global:writes++}
"""
        + mocks
        + f"""
$ensure='{ensure}'
$apply=${str(apply).lower()}
try {{
 $out=& '{str(path).replace("'", "''")}'
 if($out -isnot [hashtable]){{throw 'invalid output'}}
}} catch {{
 if(!${str(fails).lower()}){{throw}}
 $out=@{{failed=$true}}
}}
$out.writes=$global:writes
ConvertTo-Json -InputObject $out -Depth 10 -Compress
"""
    )
    result = subprocess.run(
        [
            exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            cmd,
        ],
        text=True,
        errors="replace",
        capture_output=True,
        input=json.dumps(settings),
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "MARKER" not in result.stdout
    out = json.loads(result.stdout)
    if fails:
        assert out == {"failed": True, "writes": expected_writes}
    return out


def test_domain_deploy():
    preview = probe(DOMAIN, DEPLOY)
    assert not preview["writes"] and preview["changes"]["ensure"]["new"] == "present"
    for options in (
        {},
        {"domain_name": "branch", "parent_domain_name": "example.test"},
    ):
        out = probe(DOMAIN, dict(DEPLOY, **options), apply=True)
        assert out["writes"] == 1 and out["reboot_required"]
    probe(DOMAIN, dict(DEPLOY, allow_deployment=False), apply=True, fails=True)
    probe(DOMAIN, DEPLOY, "function Test-Path {$true}", apply=True, fails=True)


LOCAL = """
function Test-Path {param($LiteralPath) $LiteralPath -like '*SYSVOL*example.test'}
function Get-CimInstance {@{DomainRole=5;Domain='example.test';Name='NODE'}}
function Get-ItemProperty {@{SysVol='SYSVOL';'DSA Working Directory'='DB';'Database log files path'='LOG'}}
function Get-ADDomain {@{DNSRoot='example.test';Forest='example.test';DomainMode='Windows2016Domain'}}
function Get-ADForest {@{Name='example.test';ForestMode='Windows2016Forest'}}
"""


def test_domain_installed():
    out = probe(DOMAIN, DEPLOY, LOCAL, apply=True)
    assert out["current"]["domain_mode"] == "WinThreshold"
    assert not out["writes"] and not out["changes"]
    probe(DOMAIN, dict(DEPLOY, domain_name="other.test"), LOCAL, apply=True, fails=True)


def test_installed_tree_rejects_wrong_forest():
    local = LOCAL.replace("Forest='example.test'", "Forest='root.test'").replace(
        "Name='example.test'", "Name='root.test'"
    )
    opts = dict(DEPLOY, domain_type="TreeDomain", parent_domain_name="ROOT.test")
    out = probe(DOMAIN, opts, local, apply=True)
    assert not out["changes"] and not out["writes"]
    probe(DOMAIN, dict(opts, parent_domain_name="other.test"), local, True, fails=True)


def test_wait_bounds():
    check(WAIT, wait_timeout=-1)
    check(WAIT, wait_timeout=3600)


DISCOVERY = """
function Get-ADDomainController {param($DomainName,$SiteName,[switch]$Discover)
 if(!$Discover -or $DomainName -ne 'example.test' -or $SiteName -ne 'East'){throw 'scope'}
 @{HostName='dc.example.test';Site='East';Domain='example.test'} }
function Get-ADDomain {
 if(!$global:writes){throw [System.Security.Authentication.AuthenticationException]::new()}
 @{DNSRoot='example.test'} }
function Start-Sleep {$global:writes++}
"""


def test_wait_poll_and_fail_closed():
    opts = dict(
        BASE,
        site_name="East",
        wait_for_valid_credentials=True,
        wait_timeout=10,
        credential=DEPLOY["credential"],
    )
    plan = probe(WAIT, opts, DISCOVERY)
    assert plan["changes"]["is_available"] == {"old": False, "new": True}
    assert not plan["writes"] and not plan["current"]["is_available"]
    assert probe(WAIT, opts, DISCOVERY, apply=True)["writes"] == 1
    probe(
        WAIT,
        dict(opts, wait_for_valid_credentials=False),
        DISCOVERY,
        apply=True,
        fails=True,
    )
    probe(WAIT, dict(opts, wait_timeout=0), DISCOVERY, apply=True, fails=True)
    ready = probe(
        WAIT,
        opts,
        DISCOVERY + "function Get-ADDomain {@{DNSRoot='example.test'}}",
        True,
    )
    assert (
        ready["current"]["is_available"]
        and not ready["changes"]
        and not ready["writes"]
    )


def test_account_validation():
    check(RODC, domain_controller_account_name="node*")
    check(
        RODC,
        allow_password_replication_account_name=["a"],
        deny_password_replication_account_name=["A"],
    )
    check(
        RODC, deny_password_replication_account_name=[], allow_policy_replacement=False
    )


ACCOUNT = dict(
    BASE,
    domain_controller_account_name="NODE",
    site_name="East",
    credential=DEPLOY["credential"],
)
DIRECTORY = """
function Get-ADDomain {@{DNSRoot='example.test';PDCEmulator='pdc.example.test'}}
function Get-ADReplicationSite {@{Name='East'}}
function Get-ADDomainController {}
function Add-ADDSReadOnlyDomainControllerAccount {param($DomainControllerAccountName,$SiteName,[switch]$NoGlobalCatalog,$InstallDns)
 if($DomainControllerAccountName -ne 'NODE' -or $SiteName -ne 'East' -or !$NoGlobalCatalog -or $InstallDns -ne $false){throw 'args'}
 $global:writes++}
"""
EXISTING = (
    DIRECTORY
    + """
function Get-ADDomainController {@{Name='NODE';Domain='example.test';IsReadOnly=$true;Site='East';IsGlobalCatalog=$true;
 ComputerObjectDN='CN=NODE';NTDSSettingsObjectDN='CN=NTDS';Enabled=$false}}
function Get-ADComputer {@{Enabled=$false}}
function Get-ADDomainControllerPasswordReplicationPolicy {param([switch]$Allowed,[switch]$Denied)
 if($Allowed){@{SamAccountName='User';DistinguishedName='CN=User'}}}
function Get-ADObject {@{options=5}}
function Set-ADObject {param($Replace) if($Replace.options -ne 4){throw 'flags'}; $global:writes++}
function Remove-ADDomainControllerPasswordReplicationPolicy {param($AllowedList) if(!$AllowedList){throw 'list'}; $global:writes++}
"""
)


def test_stage_account():
    settings = dict(ACCOUNT, is_global_catalog=False, install_dns=False)
    plan = probe(RODC, settings, DIRECTORY)
    assert plan["current"] is None and not plan["writes"]
    created = probe(RODC, settings, DIRECTORY, True)
    assert created["writes"] == 1 and created["changes"] == plan["changes"]
    probe(
        RODC,
        settings,
        DIRECTORY + "function Get-ADDomainController {throw 'access denied'}",
        True,
        fails=True,
    )
    probe(
        RODC,
        settings,
        EXISTING.replace("IsReadOnly=$true", "IsReadOnly=$false"),
        True,
        fails=True,
    )


def test_account_policy():
    opts = dict(
        ACCOUNT,
        allow_password_replication_account_name=["user"],
        allow_policy_replacement=True,
    )
    same = probe(RODC, opts, EXISTING, True)
    assert not same["changes"] and not same["writes"] and not same["current"]["enabled"]
    opts.update(is_global_catalog=False, allow_password_replication_account_name=[])
    plan = probe(RODC, opts, EXISTING)
    assert (
        not plan["writes"]
        and plan["changes"]["allow_password_replication_account_name"]["new"] == []
    )
    assert probe(RODC, opts, EXISTING, True)["writes"] == 2


def test_policy_revocation_failure_preserves_denies():
    opts = dict(
        ACCOUNT,
        deny_password_replication_account_name=["Blocked"],
        allow_password_replication_account_name=["New"],
        allow_policy_replacement=True,
    )
    mocks = EXISTING + """
$global:writes=@()
function Get-ADDomainControllerPasswordReplicationPolicy {param([switch]$Allowed,[switch]$Denied)
 if($Allowed){@{SamAccountName='User';DistinguishedName='CN=User'}}
 if($Denied){@{SamAccountName='Group';DistinguishedName='CN=Group'}}}
function Get-ADObject {param($LDAPFilter)
 @{DistinguishedName='CN=' + ($LDAPFilter -replace '^.*=|[)]$','')}}
function Add-ADDomainControllerPasswordReplicationPolicy {param($AllowedList,$DeniedList)
 if($DeniedList){$global:writes+="deny $DeniedList"}
 if($AllowedList){$global:writes+="allow $AllowedList"}}
function Remove-ADDomainControllerPasswordReplicationPolicy {param($AllowedList,$DeniedList)
 if($DeniedList){$global:writes+="unblock $DeniedList"}
 if($AllowedList){$global:writes+="revoke $AllowedList"; throw 'revocation failed'}}
"""
    probe(
        RODC,
        opts,
        mocks,
        apply=True,
        fails=True,
        expected_writes=["deny CN=Blocked", "revoke CN=User"],
    )


def test_dc_constraints():
    check(DC, read_only_replica=True)
    check(DC, use_existing_account=True, site_name="East")
    check(DC, delegated_administrator_account_name="admin")
    check(DC, flexible_single_master_operation_role=["SchemaMaster"])
    check(DC, flexible_single_master_operation_role=["Other"], allow_role_transfer=True)


PROMOTION = (
    DIRECTORY
    + """
function Install-ADDSDomainController {param([switch]$NoRebootOnCompletion,$DomainName,$Credential,$InstallDns,[switch]$NoGlobalCatalog)
 if(!$NoRebootOnCompletion -or $DomainName -ne 'example.test' -or !$Credential -or $InstallDns -ne $false -or !$NoGlobalCatalog){throw 'args'}
 $global:writes++}
"""
)


def test_dc_promote():
    opts = dict(DEPLOY, install_dns=False, is_global_catalog=False)
    assert not probe(DC, opts, PROMOTION)["writes"]
    out = probe(DC, opts, PROMOTION, True)
    assert out["writes"] == 1 and out["reboot_required"]
    probe(DC, dict(opts, allow_deployment=False), PROMOTION, True, fails=True)


WRITABLE = (
    LOCAL
    + DIRECTORY
    + """
function Get-ADDomainController {@{Name='NODE';Domain='example.test';IsReadOnly=$false;Site='West';IsGlobalCatalog=$true;
 OperationMasterRoles=@('RIDMaster','PDCEmulator')}}
function Get-Service {@{Name='DNS'}}
function Move-ADDirectoryServer {param($Site) if($Site -ne 'East'){throw 'site'}; $global:writes++}
function Move-ADDirectoryServerOperationMasterRole {param($OperationMasterRole,[switch]$Force,$Server)
 if($OperationMasterRole -ne 'SchemaMaster' -or $Server -ne 'old.example.test' -or $Force){throw 'unsafe'}; $global:writes++}
function Get-ADForest {@{SchemaMaster='old.example.test'}}
"""
)


def test_dc_reconcile():
    opts = dict(
        DEPLOY,
        flexible_single_master_operation_role=["RIDMaster"],
        allow_role_transfer=True,
    )
    out = probe(DC, opts, WRITABLE, True)
    assert not out["writes"] and not out["changes"]
    opts.update(
        site_name="East", flexible_single_master_operation_role=["SchemaMaster"]
    )
    plan = probe(DC, opts, WRITABLE)
    assert not plan["writes"] and plan["changes"]["site_name"]["old"] == "West"
    updated = probe(DC, opts, WRITABLE, True)
    assert updated["writes"] == 2 and updated["changes"] == plan["changes"]
    probe(
        DC,
        opts,
        WRITABLE.replace("IsReadOnly=$false", "IsReadOnly=$true"),
        True,
        fails=True,
    )


def test_missing_sysvol_fails_closed():
    probe(DOMAIN, DEPLOY, LOCAL + "function Test-Path {$false}", True, fails=True)


def test_staged_dc_requires_matching_account():
    opts = dict(DEPLOY, use_existing_account=True)
    probe(DC, opts, DIRECTORY, fails=True)
    staged = (
        EXISTING
        + """
function Get-CimInstance {@{DomainRole=2;Name='NODE'}}
function Install-ADDSDomainController {param([switch]$UseExistingAccount)
 if(!$UseExistingAccount){throw 'expected staged'}; $global:writes++}
"""
    )
    assert probe(DC, opts, staged, True)["writes"] == 1
    probe(DC, opts, staged.replace("Enabled=$false", "Enabled=$true"), True, fails=True)


def test_rodc_local_get_and_delegate():
    local = (
        LOCAL
        + EXISTING
        + """
function Get-Service {}
function Get-ADObject {param($LDAPFilter)
 if($LDAPFilter -ne '(sAMAccountName=Operator)'){throw 'selector'}; @{DistinguishedName='CN=Operator'}}
function Set-ADComputer {param($ManagedBy) if($ManagedBy -ne 'CN=Operator'){throw 'manager'}; $global:writes++}
"""
    )
    out = probe(DC, BASE, local, ensure="get")
    assert (
        out["current"]["read_only_replica"] and not out["changes"] and not out["writes"]
    )
    opts = dict(
        DEPLOY,
        site_name="East",
        read_only_replica=True,
        delegated_administrator_account_name="Operator",
    )
    assert probe(DC, opts, local, True)["writes"] == 1


def test_policy_incomplete_source_refused():
    opts = dict(
        ACCOUNT,
        allow_password_replication_account_name=[],
        allow_policy_replacement=True,
    )
    probe(
        RODC,
        opts,
        EXISTING.replace("DistinguishedName='CN=User'", "DistinguishedName=$null"),
        False,
        fails=True,
    )


def test_wait_ad_discovery_no_domain():
    script = """
function Get-ADDomainController { throw [System.ComponentModel.Win32Exception]::new(1355) }
"""
    unavailable = probe(WAIT, BASE, script, ensure="get")
    assert not unavailable["current"]["is_available"] and not unavailable["changes"]
    probe(WAIT, BASE, script.replace("1355", "5"), ensure="get", fails=True)


@pytest.mark.parametrize("slug,mocks", [(DOMAIN, ""), (DC, PROMOTION)])
def test_reboot_signal(slug, mocks):
    opts = (
        dict(DEPLOY, install_dns=False, is_global_catalog=False)
        if slug == DC
        else DEPLOY
    )
    assert "reboot_requested" not in probe(slug, opts, mocks)
    for flag in (None, True, False):
        data = dict(opts) if flag is None else dict(opts, suppress_reboot=flag)
        out = probe(slug, data, mocks, True)
        assert out["reboot_required"] and out["reboot_requested"] is (flag is False)
        assert out["writes"] == 1


def test_deployment_observation():
    missing = probe(DOMAIN, BASE, ensure="get")["current"]
    assert missing["domain_exist"] is False and missing["dns_root"] is None
    assert (
        probe(DOMAIN, BASE, LOCAL, ensure="get")["current"]["domain_type"]
        == "ChildDomain"
    )
    for slug, opts, absent, present in (
        (DC, BASE, "", WRITABLE),
        (RODC, ACCOUNT, DIRECTORY, EXISTING),
    ):
        spec = importlib.import_module("saltext.ad.resources." + slug)
        assert "ensure" not in spec.FIELDS and not spec.ABSENT
        for mocks, expected in ((absent, False), (present, True)):
            out = probe(slug, opts, mocks, ensure="get")
            assert out["current"]["ensure"] is expected and not out["writes"]


COUNTER = r"""
function Get-ADDomainController {}
function Test-Path { $true }
function Get-ItemProperty {param($LiteralPath)
 $Name=$key
 if($LiteralPath -ne 'HKLM:\SOFTWARE\SaltextAD\WaitForDomain' -or $Name -notmatch '^[A-F0-9]{64}$'){throw 'scope'}
 @{$Name=$global:attempts}}
function New-Item {throw 'unexpected key creation'}
function New-ItemProperty {param($LiteralPath,$Name,$Value,$PropertyType)
 if($Value -ne ($global:attempts + 1) -or $PropertyType -ne 'DWord'){throw 'increment'}
 $global:writes++}
function Remove-ItemProperty { $global:writes++ }
$global:attempts=1
"""


def test_restart_budget():
    check(WAIT, restart_count=-1)
    check(WAIT, restart_count=11)
    opts = dict(BASE, wait_timeout=0, restart_count=2)
    plan = probe(WAIT, opts, COUNTER)
    assert plan["writes"] == 0 and "reboot_required" not in plan
    out = probe(WAIT, opts, COUNTER, True)
    assert out["reboot_required"] and out["reboot_requested"] and out["writes"] == 1
    for count in (2, -1, "'invalid'"):
        probe(WAIT, opts, COUNTER + f"$global:attempts={count}", True, fails=True)
    probe(WAIT, dict(opts, restart_count=0), COUNTER, True, fails=True)


def test_restart_recovery():
    ready = (
        COUNTER
        + """
function Get-ADDomainController {@{HostName='dc.example.test';Site='East';Domain='example.test'}}
function Get-ADDomain {@{DNSRoot='example.test'}}
"""
    )
    opts = dict(BASE, restart_count=2)
    info = probe(WAIT, opts, ready, ensure="get")
    assert (
        info["current"]["site_name"] == "East"
        and info["current"]["wait_timeout"] == 300
    )
    assert info["current"]["restart_count"] == 2 and not info["writes"]
    plan = probe(WAIT, opts, ready)
    assert (
        plan["changes"] == {"restart_attempts": {"old": 1, "new": 0}}
        and not plan["writes"]
    )
    assert probe(WAIT, opts, ready, True)["writes"] == 1
    repeat = probe(WAIT, opts, ready + "$global:attempts=0", True)
    assert not repeat["changes"] and not repeat["writes"]


def test_qualified_delegate():
    for slug in (DC, RODC):
        spec = importlib.import_module("saltext.ad.resources." + slug)
        opts = dict(
            spec.EXAMPLE,
            delegated_administrator_account_name=r"EXAMPLE\Operator",
            site_name="East",
        )
        if slug == DC:
            opts["read_only_replica"] = True
        spec.validate(opts, "present")
    directory = (
        EXISTING
        + """
function Get-ADDomain {@{DNSRoot='example.test';PDCEmulator='pdc.example.test';NetBIOSName='EXAMPLE'}}
function Get-ADComputer {@{Enabled=$false;ManagedBy='CN=Operator'}}
function Get-ADObject {@{sAMAccountName='Operator';DistinguishedName='CN=Operator'}}
function Set-ADComputer {$global:writes++}
"""
    )
    opts = dict(ACCOUNT, delegated_administrator_account_name=r"EXAMPLE\Operator")
    assert not probe(RODC, opts, directory, True)["changes"]
    probe(RODC, opts, directory.replace("'EXAMPLE'", "'OTHER'"), True, fails=True)


def test_stage_empty_policy():
    opts = dict(
        ACCOUNT,
        allow_password_replication_account_name=[],
        allow_policy_replacement=True,
    )
    script = (
        DIRECTORY
        + """
function Add-ADDSReadOnlyDomainControllerAccount {param([string[]]$AllowPasswordReplicationAccountName)
 if(!$PSBoundParameters.ContainsKey('AllowPasswordReplicationAccountName') -or $AllowPasswordReplicationAccountName.Count){throw 'missing empty list'}
 $global:writes++}
"""
    )
    assert probe(RODC, opts, script, True)["writes"] == 1


def test_pending_domain_info():
    out = probe(DOMAIN, BASE, "function Test-Path {$true}", ensure="get")
    assert out["current"]["domain_exist"] and out["current"]["promotion_pending"]
    assert not out["changes"] and "reboot_required" not in out


def test_wait_find_one(tmp_path, monkeypatch):
    # Substitute the static .NET locator in an isolated copy, never contact AD.
    script = (ROOT / (WAIT + ".ps1")).read_text(encoding="utf-8")
    locator = "[System.DirectoryServices.ActiveDirectory.DomainController]::FindOne"
    assert locator in script
    fake = """
class OfflineLocator {
    static [object] FindOne([object]$context,[string]$site) {
        if($context.Name -ne 'example.test' -or $site -ne 'East'){throw 'scope'}
        return [OfflineLocator]::new()
    }
    [string]$SiteName = 'East'
    [void] Dispose() {}
}
"""
    (tmp_path / (WAIT + ".ps1")).write_text(
        fake + script.replace(locator, "[OfflineLocator]::FindOne"), encoding="utf-8"
    )
    monkeypatch.setitem(probe.__globals__, "ROOT", tmp_path)
    opts = dict(BASE, site_name="East", discovery_method="FindOne")
    out = probe(
        WAIT, opts, "function Get-ADDomainController {throw 'ADWS'}", ensure="get"
    )
    assert out["current"]["site_name"] == "East" and out["current"]["is_available"]
