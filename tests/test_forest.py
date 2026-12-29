"""Offline forest provider checks; never load the AD module."""

import base64
import importlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "src/saltext/ad/resources"


def spec(slug):
    return importlib.import_module("saltext.ad.resources." + slug)


def exercise(slug, mocks, checks, transform=None):
    path = ROOT / (slug + ".ps1")
    assert path.is_file()
    if not shutil.which("powershell.exe"):
        pytest.skip("Windows PowerShell required")
    body = path.read_text(encoding="utf8")
    if transform:
        body = transform(body)
    code = (
        """
$ErrorActionPreference = 'Stop'
$null = ConvertTo-Json @{}
$PSModuleAutoLoadingPreference = 'None'
function Import-Module { throw 'Unexpected module' }
function Has($key) { $null -ne $s.PSObject.Properties[$key] }
function Credential($value) { 'synthetic-marker' }
$writes = [Collections.ArrayList]::new()
$ensure = 'present'
$apply = $false
"""
        + mocks
        + "\nfunction Invoke-Subject {\n"
        + body
        + "\n}\n"
        + checks
    )
    code = code.replace("Import-Module ActiveDirectory", "# AD disabled")
    cmd = base64.b64encode(code.encode("utf-16le")).decode()
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", cmd],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert b"synthetic-marker" not in result.stdout
    return json.loads(result.stdout)


@pytest.mark.parametrize("kind", ["Domain", "Forest"])
def test_levels(kind):
    slug = kind.lower() + "_functional_level"
    key = kind.lower() + "_mode"
    assert spec(slug).REQUIRED == (key,)
    assert "Windows2025" + kind in spec(slug).FIELDS[key]
    result = exercise(
        slug,
        """
$s = [pscustomobject]@{prefix_identity='a.test';prefix_mode='Windows2016Kind';allow_raise=$true}
$mode = 'Windows2012Kind'
function Get-ADKind($Identity){ if($Identity -ne 'a.test'){throw}; @{KindMode=$mode} }
function Set-ADKindMode($Identity,$KindMode,$Confirm){
    if($Confirm -or $Identity -ne 'a.test'){throw}; $null=$writes.Add($KindMode)
}
""".replace("Kind", kind).replace("prefix_", kind.lower() + "_"),
        """
$p=Invoke-Subject
if($writes.Count){throw}
$apply=$true
$a=Invoke-Subject
$mode='Windows2016Kind'
$n=Invoke-Subject
$mode='Windows2025Kind'
try { Invoke-Subject; throw 'allowed' } catch { if($_.Exception.Message -eq 'allowed'){throw} }
ConvertTo-Json @($p,$a,$n,$writes) -Depth 6
""".replace("Kind", kind),
    )
    preview, applied, repeat, writes = result
    assert preview == applied
    assert preview["changes"][key] == {
        "old": "Windows2012" + kind,
        "new": "Windows2016" + kind,
    }
    assert repeat["changes"] == {}
    assert writes == ["Windows2016" + kind]


def test_optional_feature():
    assert spec("optional_feature").SECRETS == ("enterprise_administrator_credential",)
    preview, applied, repeat, writes = exercise(
        "optional_feature",
        """
$s=[pscustomobject]@{forest_fqdn='a.test';feature_name='F';allow_enable=$true}
function Get-ADForest { @{RootDomain='a.test';DomainNamingMaster='dc';ForestMode=5} }
function Get-ADDomain { @{DomainMode=4} }
function Get-ADOptionalFeature($Identity,$Server,$Credential){
    if($Server -ne 'dc' -or $Identity -ne 'F' -or !$Credential){throw}
    @{EnabledScopes=$scopes;RequiredForestMode=$required;RequiredDomainMode=4}
}
function Enable-ADOptionalFeature($Identity,$Server,$Target,$Scope,$Credential,$Confirm){
    if($Server -ne 'dc' -or $Target -ne 'a.test' -or !$Credential -or $Confirm){throw}
    $null=$writes.Add($Scope)
}
""",
        """
$required=6; $scopes=@()
try { Invoke-Subject; throw 'allowed' } catch { if($_.Exception.Message -eq 'allowed'){throw} }
$required=5
$p=Invoke-Subject
if($writes.Count){throw}
$apply=$true
$a=Invoke-Subject
$scopes=@('CN=Partitions,CN=Configuration,DC=a,DC=test')
$n=Invoke-Subject
ConvertTo-Json @($p,$a,$n,$writes) -Depth 6
""",
    )
    assert preview == applied
    assert preview["changes"] == {"enabled": {"old": False, "new": True}}
    assert repeat["current"]["enabled"] and not repeat["changes"]
    assert writes == ["ForestOrConfigurationSet"]


def test_properties_conflicts():
    validate = spec("forest_properties").validate
    key = "user_principal_name_suffix"
    for invalid in (
        {key: [], key + "_to_add": []},
        {key + "_to_remove": ["X"], key + "_to_add": ["x"]},
        {"tombstone_lifetime": 0},
    ):
        with pytest.raises(ValueError):
            validate({"forest_name": "a.test", **invalid}, "present")


def test_properties():
    p, a, n, writes = exercise(
        "forest_properties",
        """
$s=[pscustomobject]@{
    forest_name='a.test';credential='ref';user_principal_name_suffix_to_add=@('a','c')
    user_principal_name_suffix_to_remove=@('b','z'); service_principal_name_suffix=@()
    tombstone_lifetime=180
}
function Get-ADForest { @{Name='a.test';UpnSuffixes=$upn;SpnSuffixes=$spn} }
function Get-ADRootDSE { @{configurationNamingContext='CN=Configuration,DC=a,DC=test'} }
function Get-ADObject { @{tombstonelifetime=$days} }
function Set-ADForest($Server,$Credential,$UpnSuffixes,$SpnSuffixes){
    if($Server -ne 'a.test' -or !$Credential -or $null -ne $SpnSuffixes){throw}
    $null=$writes.Add($UpnSuffixes)
}
function Set-ADObject($Identity,$Replace,$Server,$Credential){
    if($Server -ne 'a.test' -or !$Credential -or $Identity -notlike 'CN=Directory Service,*'){throw}
    $null=$writes.Add($Replace.tombstonelifetime)
}
""",
        """
$upn=@('A','b','other');$spn=@('x');$days=120
$p=Invoke-Subject
if($writes.Count){throw}
$apply=$true
$a=Invoke-Subject
$upn=@('other','c','A');$spn=@();$days=180
$n=Invoke-Subject
ConvertTo-Json @($p,$a,$n,$writes) -Depth 6
""",
    )
    assert p == a
    assert p["changes"]["service_principal_name_suffix"] == {"old": ["x"], "new": []}
    assert set(p["changes"]["user_principal_name_suffix"]["new"]) == {"A", "other", "c"}
    assert not n["changes"]
    assert writes == [{"Add": ["c"], "Remove": ["b"]}, 180]


def test_trust_selection():
    module = spec("domain_trust")
    assert module.ABSENT
    for bad in (
        {"source_domain_name": "B.test", "target_domain_name": "b.test"},
        {"source_domain_name": "a.test", "target_domain_name": "b.test"},
    ):
        with pytest.raises(ValueError):
            module.validate(bad, "present")
    module.validate(module.EXAMPLE, "present")


def test_trust_lifecycle():
    def isolate(body):
        start = body.index("function Open-TrustPair")
        end = body.index("\n}", start)
        return (
            body[:start] + "function Open-TrustPair($kind) { $fake, 'peer'" + body[end:]
        )

    create, update, replace, delete, writes = exercise(
        "domain_trust",
        """
$s=[pscustomobject]@{
    source_domain_name='a.test';target_domain_name='b.test';trust_type='External'
    trust_direction='Inbound';target_credential='ref';allow_trust_recreation=$false
}
function Get-ADDomain($Server,$Credential){
    if(($Server -eq 'b.test') -ne [bool]$Credential){throw}
    @{DNSRoot=$Server;Forest=$Server}
}
function Get-ADTrust($Server,$Credential){
    if($Server -eq 'a.test'){return $row}
    if($Server -ne 'b.test' -or !$Credential){throw}
    if($row){
        $mirror=$row.Clone();$mirror.Target='a.test'
        $mirror.Direction=@{Inbound='Outbound';Outbound='Inbound'}[$row.Direction]
        return $mirror
    }
}
$fake=[pscustomobject]@{}
$fake | Add-Member ScriptMethod CreateTrustRelationship {param($peer,$dir) $null=$writes.Add("create $dir")}
$fake | Add-Member ScriptMethod UpdateTrustRelationship {param($peer,$dir) $null=$writes.Add("update $dir")}
$fake | Add-Member ScriptMethod DeleteTrustRelationship {param($peer) $null=$writes.Add('delete')}
""",
        """
$row=$null
$p=Invoke-Subject
if($writes.Count){throw}
$apply=$true
$c=Invoke-Subject
$row=@{Target='b.test';IntraForest=$false;ForestTransitive=$false;TrustType='Uplevel';Direction='Outbound'}
$u=Invoke-Subject
$row.Direction='Inbound'
$n=Invoke-Subject
if($n.changes.Count){throw}
$s.trust_type='Forest'
try { Invoke-Subject; throw 'allowed' } catch { if($_.Exception.Message -eq 'allowed'){throw} }
$s.allow_trust_recreation=$true
$r=Invoke-Subject
$row.ForestTransitive=$true
$ensure='absent'
$d=Invoke-Subject
$row=$null
$n=Invoke-Subject
if($n.changes.Count){throw}
ConvertTo-Json @($c,$u,$r,$d,$writes) -Depth 6
""",
        isolate,
    )
    assert create["current"] is None and create["changes"]["ensure"]["new"] == "present"
    assert update["changes"] == {
        "trust_direction": {"old": "Outbound", "new": "Inbound"}
    }
    assert replace["changes"] == {"trust_type": {"old": "External", "new": "Forest"}}
    assert delete["changes"]["ensure"]["new"] == "absent"
    assert writes == [
        "create Inbound",
        "update Inbound",
        "delete",
        "create Inbound",
        "delete",
    ]


def test_trust_reject_incomplete_inventory():
    result = exercise(
        "domain_trust",
        """
$s=[pscustomobject]@{source_domain_name='a.test';target_domain_name='b.test'}
function Get-ADDomain { @{DNSRoot='a.test'} }
function Get-ADTrust { @{Target=$null} }
""",
        """
$ensure='get'
try { $null=Invoke-Subject; 'false' } catch { 'true' }
""",
    )
    assert result is True


@pytest.mark.parametrize("kind", ["Domain", "Forest"])
def test_raise_guard_case(kind):
    got = exercise(
        kind.lower() + "_functional_level",
        """
$s=[pscustomobject]@{prefix_identity='a.test';prefix_mode='Windows2016Kind';allow_raise=$true}
function Get-ADKind { @{KindMode=$mode} }
function Set-ADKindMode { $null=$writes.Add('unsafe') }
""".replace("Kind", kind).replace("prefix_", kind.lower() + "_"),
        """
$apply=$true
$mode='windows2025Kind'
try { $null=Invoke-Subject } catch { $blocked=$true }
$mode='Windows2016Kind';$s.allow_raise=$false
$n=Invoke-Subject
$mode='Windows2012Kind'
try { $null=Invoke-Subject } catch { $denied=$true }
ConvertTo-Json @($blocked,$denied,$n.changes,$writes.Count)
""".replace("Kind", kind),
    )
    assert got == [True, True, {}, 0]


def test_trust_peer_readback():
    got = exercise(
        "domain_trust",
        """
$s=[pscustomobject]@{source_domain_name='a.test';target_domain_name='b.test';target_credential='ref';
    trust_type='External';trust_direction='Bidirectional'}
function Get-ADDomain($Server,$Credential){ @{DNSRoot=$Server;Forest=$Server} }
function Get-ADTrust($Server,$Credential){
    if($Server -eq 'a.test'){return $row}
    if(!$Credential){throw 'missing credential'}
    $peer
}
""",
        """
$row=@{Target='b.test';IntraForest=$false;ForestTransitive=$false;TrustType='Uplevel';Direction='BiDirectional'}
$peer=$row.Clone();$peer.Target='a.test'
$n=Invoke-Subject
$peer.Direction='Inbound'
try { $null=Invoke-Subject } catch { $bad=$true }
$row=$null;$ensure='absent'
try { $null=Invoke-Subject } catch { $partial=$true }
$peer=$null
$d=Invoke-Subject
ConvertTo-Json @($n.current.trust_direction,$n.changes,$bad,$partial,$d.changes)
""",
    )
    assert got == ["Bidirectional", {}, True, True, {}]


def test_feature_missing_requirements():
    got = exercise(
        "optional_feature",
        """
$s=[pscustomobject]@{forest_fqdn='a.test';feature_name='F';allow_enable=$true}
function Get-ADForest { @{RootDomain='a.test';DomainNamingMaster='dc';ForestMode=5} }
function Get-ADDomain { @{DomainMode=4;DNSRoot='a.test'} }
function Get-ADOptionalFeature { $feature }
function Enable-ADOptionalFeature { $null=$writes.Add('enable') }
""",
        """
$apply=$true
$feature=@{EnabledScopes=@();RequiredDomainMode=$null}
try { $null=Invoke-Subject } catch { $bad=$true }
$feature.RequiredForestMode=4
$ok=Invoke-Subject
$s.allow_enable=$false
try { $null=Invoke-Subject } catch { $denied=$true }
$feature.EnabledScopes=@('scope')
$n=Invoke-Subject
ConvertTo-Json @($bad,$ok.changes.enabled.new,$denied,$n.changes,$writes.Count)
""",
    )
    assert got == [True, True, True, {}, 1]


def test_properties_partition_and_replace():
    got = exercise(
        "forest_properties",
        """
$s=[pscustomobject]@{forest_name='a.test';service_principal_name_suffix=@('new');user_principal_name_suffix=@()}
function Get-ADForest { @{Name='a.test';UPNSuffixes=$upn;SPNSuffixes=$spn} }
function Get-ADRootDSE { @{configurationNamingContext=$partition} }
function Get-ADObject { @{tombstoneLifetime=$null} }
function Set-ADForest($UPNSuffixes,$SPNSuffixes){
    if(!$PSBoundParameters.ContainsKey('UPNSuffixes') -or $null -ne $UPNSuffixes){throw}
    $null=$writes.Add($SPNSuffixes.Replace)
}
""",
        """
$upn=@('other');$spn=@('old');$apply=$true
$partition='CN=Configuration,DC=wrong,DC=test'
try { $null=Invoke-Subject } catch { $bad=$true }
$partition='CN=Configuration,DC=a,DC=test'
$a=Invoke-Subject
$spn=@('NEW');$upn=@()
$n=Invoke-Subject
ConvertTo-Json @($bad,$a.current.tombstone_lifetime,$n.changes,$writes) -Depth 6
""",
    )
    assert got == [True, None, {}, [["new"]]]


def test_trust_absent_dsc_and_endpoint_validation():
    from saltext.ad import engine

    module = spec("domain_trust")
    engine.validate(
        module, dict(module.EXAMPLE, allow_trust_recreation=False), "absent"
    )
    for key in module.KEYS:
        for value in ("bad.test:123", "bad.test/other", "bad..test", " example.test"):
            with pytest.raises(engine.Invalid):
                engine.validate(module, {**module.EXAMPLE, key: value}, "present")


def test_trust_wrong_source():
    got = exercise(
        "domain_trust",
        """
$s=[pscustomobject]@{source_domain_name='a.test';target_domain_name='b.test'}
function Get-ADDomain { @{DNSRoot='a.test';DistinguishedName='DC=a,DC=test'} }
function Get-ADTrust { @{Target='b.test';Source=$sourceDN;Direction='Outbound';TrustType='Uplevel';
    IntraForest=$false;ForestTransitive=$false} }
""",
        """
$ensure='get';$sourceDN='DC=a,DC=test'
$trust=Invoke-Subject
$sourceDN='DC=other,DC=test'
try { $null=Invoke-Subject } catch { $bad=$true }
ConvertTo-Json @($trust.current.trust_type,$bad)
""",
    )
    assert got == ["External", True]


@pytest.mark.parametrize("kind", ["Domain", "Forest"])
def test_explicit_level_rollback(kind):
    slug = kind.lower() + "_functional_level"
    result = exercise(
        slug,
        """
$s=[pscustomobject]@{prefix_identity='a.test';prefix_mode='Windows2012R2Kind';lower_from='Windows2016Kind'}
$mode='Windows2016Kind'
function Get-ADKind { @{KindMode=$mode} }
function Set-ADKindMode($Identity,$KindMode,$Confirm){
    if($Confirm -or $Identity -ne 'a.test'){throw}; $null=$writes.Add($KindMode)
}
""".replace("Kind", kind).replace("prefix_", kind.lower() + "_"),
        """
$preview=Invoke-Subject
if($writes.Count){throw}
$apply=$true
$mode='Windows2025Kind'
$blocked=$false
try { $null=Invoke-Subject } catch { $blocked=$true }
if(!$blocked -or $writes.Count){throw}
$mode='Windows2016Kind'
$a=Invoke-Subject
$mode='Windows2012R2Kind'
$n=Invoke-Subject
ConvertTo-Json @($preview,$a,$n,$writes) -Depth 6
""".replace("Kind", kind),
    )
    preview, applied, repeat, writes = result
    assert preview == applied and repeat["changes"] == {}
    assert writes == ["Windows2012R2" + kind]
    with pytest.raises(ValueError):
        spec(slug).validate(
            {**spec(slug).EXAMPLE, "lower_from": "Windows2016" + kind}, "present"
        )
