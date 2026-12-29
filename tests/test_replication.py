"""Exercise the PowerShell bodies with isolated in-memory cmdlet substitutes."""
import base64
import json
import shutil
import subprocess
from importlib import import_module
from pathlib import Path

import pytest

RES = Path(__file__).resolve().parents[1] / "src/saltext/ad/resources"
SITE = "replication_site"
NET = "replication_subnet"
LINK = "replication_site_link"
DC = "domain_controller_properties"


def spec(slug):
    return import_module("saltext.ad.resources." + slug)


def probe(slug, setup, scenario):
    exe = shutil.which("powershell.exe") or shutil.which("pwsh")
    if not exe:
        pytest.skip("PowerShell required")
    script = (RES / (slug + ".ps1")).read_text(encoding="utf-8")
    command = """
$ErrorActionPreference = 'Stop'
$null = @{} | ConvertTo-Json
$PSModuleAutoLoadingPreference = 'None'
function Import-Module {}
function Has($key) { $null -ne $s.PSObject.Properties[$key] }
$script:writes = @()
function Check($ensure='present', $apply=$false) {
""" + script + "\n}\n" + setup + "\n" + scenario + """
@{results=$results;writes=$script:writes} | ConvertTo-Json -Compress -Depth 12
"""
    encoded = base64.b64encode(command.encode("utf-16le")).decode()
    result = subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True, timeout=30, check=False,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")[:1500]
    return json.loads(result.stdout)


CYCLE = """
$results = @((Check get), (Check), (Check present $true), (Check present $true))
"""


def test_freshness():
    dc = spec(DC)
    assert dc.ABSENT is False and dc.FIELDS["is_single_instance"] == ("Yes",)
    for value in (-1, 2**32):
        with pytest.raises(ValueError):
            dc.validate(dict(dc.EXAMPLE, content_freshness=value), "present")
    out = probe(DC, """
$s = [pscustomobject]@{is_single_instance='Yes';content_freshness=0}
$row = [pscustomobject]@{MaxOfflineTimeInDays=60}
function Get-CimInstance($Namespace,$ClassName) {
    if ($Namespace -ne 'ROOT/MicrosoftDfs' -or $ClassName -ne 'DfsrMachineConfig') {throw 'scope'}
    $row
}
function Set-CimInstance($InputObject,$Property) {
    $script:writes += $Property.MaxOfflineTimeInDays
    $InputObject.MaxOfflineTimeInDays = $Property.MaxOfflineTimeInDays
}
""", CYCLE)
    read, plan, apply, repeat = out["results"]
    assert read["current"]["content_freshness"] == 60 and not read["changes"]
    assert plan == apply and plan["changes"] == {"content_freshness": {"old": 60, "new": 0}}
    assert out["writes"] == [0] and not repeat["changes"]

def test_site_rename():
    assert spec(SITE).KEYS == ("name",) and spec(SITE).ABSENT
    out = probe(SITE, """
$s = [pscustomobject]@{name='Branch';rename_default_first_site_name=$true;description='HQ'}
$record = [pscustomobject]@{Name='Default-First-Site-Name';Description='';DistinguishedName='dn';ObjectGUID='id'}
function Get-ADReplicationSite($Filter) {
    if ($record.Name -eq $targetName) { $record }
}
function Rename-ADObject($Identity,$NewName) {
    $script:writes += $NewName
    $record.Name = $NewName
}
function Set-ADReplicationSite($Identity,$Description) {
    $script:writes += $Description
    $record.Description = $Description
}
""", CYCLE)
    read, plan, apply, repeat = out["results"]
    assert read == {"current": None, "changes": {}}
    assert plan == apply and plan["changes"]["name"]["old"] == "Default-First-Site-Name"
    assert plan["changes"]["ensure"]["new"] == "present"
    assert out["writes"] == ["Branch", "HQ"] and not repeat["changes"]

def test_subnet_assignment():
    sub = spec(NET)
    assert sub.REQUIRED == ("site",)
    for value in ("10.0.0.1/24", "10.0.0.1", "10.0.0.0/255.255.255.0", "?"):
        with pytest.raises(ValueError):
            sub.validate({"name": value}, "get")
    sub.validate({"name": "2001:db8::/32"}, "get")
    out = probe(NET, """
$s = [pscustomobject]@{name='10.1.0.0/16';site='Branch';location=''}
$record = [pscustomobject]@{Name=$s.name;Site=$null;Location='old';Description='keep';ObjectGUID='id'}
function Get-ADReplicationSubnet { $record }
function Get-ADReplicationSite($Identity) {
    if ($Identity -notin 'Branch','CN=Branch') { throw 'site' }
    [pscustomobject]@{Name='Branch';DistinguishedName='CN=Branch'}
}
function Set-ADReplicationSubnet($Site,$Clear,$Identity,$Description) {
    if ($Description -or $Clear -notcontains 'location') {throw 'bad patch'}
    $script:writes += $Site
    $record.Site=$Site
    $record.Location=$null
}
""", CYCLE)
    read, plan, apply, repeat = out["results"]
    assert read["current"]["site"] == ""
    assert plan == apply and set(plan["changes"]) == {"site", "location"}
    assert repeat["current"]["description"] == "keep" and not repeat["changes"]
    assert out["writes"] == ["CN=Branch"]

SITES = """
function Get-ADReplicationSite($Identity) {
    $cn = $Identity -replace '^CN=', ''
    [pscustomobject]@{Name=$cn;DistinguishedName="CN=$cn"}
}
"""


def test_link_delta():
    link = spec(LINK)
    for invalid in ({"cost": 0}, {"cost": 32768}, {"replication_frequency_in_minutes": 14},
                    {"sites_included": ["HQ"], "sites_excluded": ["hq"]}):
        with pytest.raises(ValueError):
            link.validate(dict(link.EXAMPLE, **invalid), "present")
    out = probe(LINK, SITES + """
$s = [pscustomobject]@{name='L';sites_included=@('a','C');sites_excluded=@('B','X');
    option_two_way_sync=$false;option_disable_compression=$true;cost=100}
$record = [pscustomobject]@{Name='L';SitesIncluded=@('CN=A','CN=B','CN=D');Cost=70;
    Options=11;ReplicationFrequencyInMinutes=15;ObjectGUID='id'}
function Get-ADReplicationSiteLink { $record }
function Set-ADReplicationSiteLink($SitesIncluded,$Replace,$Cost) {
    $script:writes += @{members=$SitesIncluded;options=$Replace.options;cost=$Cost}
    $record.Cost = $Cost
    $record.Options = $Replace.options
    $record.SitesIncluded = @('CN=A','CN=D','CN=C')
}
""", CYCLE)
    read, plan, apply, repeat = out["results"]
    assert read["current"]["sites_included"] == ["A", "B", "D"]
    assert plan == apply and not repeat["changes"]
    assert sorted(plan["changes"]["sites_included"]["new"]) == ["A", "C", "D"]
    assert out["writes"] == [{"members": {"Add": ["CN=C"], "Remove": ["CN=B"]},
                              "options": 13, "cost": 100}]

@pytest.mark.parametrize(("slug", "kind", "settings"), [
    (SITE, "Site", "name='Branch';rename_default_first_site_name=$true"),
    (NET, "Subnet", "name='10.1.0.0/16';site='Branch'"),
    (LINK, "SiteLink", "name='L';sites_included=@('A','B');option_change_notification=$true"),
])
def test_replication_lifecycle(slug, kind, settings):
    setup = (SITES if slug != SITE else "") + "$s = [pscustomobject]@{" + settings + "}\n"
    setup += """
$script:record = $null
function Get-ADReplicationKIND {
    if ($script:denied) { throw 'denied' }
    if ($script:record) { $script:record }
}
function New-ADReplicationKIND($Name,$Site,$SitesIncluded,$OtherAttributes) {
    $script:writes += 'new'
    $script:record = [pscustomobject]@{Name=$Name;Site=$Site;SitesIncluded=$SitesIncluded;
        Options=$OtherAttributes.options;ObjectGUID='id'}
}
function Remove-ADReplicationKIND($Identity,$Confirm) {
    if ($Identity -ne 'id' -or $Confirm -ne $false) {throw 'wrong deletion'}
    $script:writes += 'remove'
    $script:record = $null
}
""".replace("KIND", kind)
    out = probe(slug, setup, CYCLE + """
$s = [pscustomobject]@{name=$s.name}
$results += @((Check absent), (Check absent $true), (Check absent $true))
$script:denied = $true
try { $null = Check present $true; throw 'expected denial' }
catch { if ($_.Exception.Message -ne 'denied') {throw} }
""")
    read, plan, apply, repeat, remove, removed, gone = out["results"]
    assert read == gone == {"current": None, "changes": {}}
    assert plan == apply and plan["changes"]["ensure"]["new"] == "present"
    assert repeat["current"] and not repeat["changes"]
    assert remove == removed and remove["changes"]["ensure"]["new"] == "absent"
    assert out["writes"] == ["new", "remove"]


def test_link_filtered_exclusions():
    from saltext.ad import engine

    settings = {"name": "L", "sites_excluded": ["a", "C"]}
    engine.validate(spec(LINK), settings, "get")
    with pytest.raises(ValueError):
        engine.validate(spec(LINK), settings, "absent")
    out = probe(LINK, SITES + """
$s = [pscustomobject]@{name='L';sites_excluded=@('a','C')}
function Get-ADReplicationSiteLink {
    [pscustomobject]@{Name='L';SitesIncluded=@('CN=A','CN=B');Options=@(7)}
}
""", """
$results = @((Check get))
$s.sites_excluded = @('B')
$results += (Check get)
""")
    first, second = out["results"]
    assert first["current"]["sites_excluded"] == ["C"]
    assert second["current"]["sites_excluded"] == []
    assert first["current"]["option_two_way_sync"] is True
    assert not first["changes"] and not out["writes"]


def test_site_read_rename_intent():
    from saltext.ad import engine

    settings = {"name": "Branch", "rename_default_first_site_name": True}
    engine.validate(spec(SITE), settings, "get")
    with pytest.raises(ValueError):
        engine.validate(spec(SITE), settings, "absent")
    out = probe(SITE, """
$s = [pscustomobject]@{name='Branch';rename_default_first_site_name=$true;description=''}
$record = [pscustomobject]@{Name='Branch';Description='office';ObjectGUID='id'}
function Get-ADReplicationSite { $record }
function Set-ADReplicationSite($Identity,$Clear) {
    $script:writes += $Clear
    $record.Description = $null
}
""", CYCLE)
    read, plan, apply, repeat = out["results"]
    assert read["current"]["rename_default_first_site_name"] is True
    assert plan == apply and not repeat["changes"]
    assert out["writes"] == ["description"]


def test_link_one_site_opt_in_and_clear():
    out = probe(LINK, SITES + """
$s = [pscustomobject]@{name='L';sites_excluded=@('B');description='';
    option_change_notification=$false;replication_frequency_in_minutes=20}
$record = [pscustomobject]@{Name='L';SitesIncluded=@('CN=A','CN=B');Description='old';
    Options=1;ObjectGUID='id';ReplicationFrequencyInMinutes=15}
function Get-ADReplicationSiteLink { $record }
function Set-ADReplicationSiteLink($SitesIncluded,$Clear,$ReplicationFrequencyInMinutes) {
    $script:writes += @{members=$SitesIncluded;clear=$Clear;minutes=$ReplicationFrequencyInMinutes}
    $record.SitesIncluded = @('CN=A')
    $record.Description = $null
    $record.Options = $null
    $record.ReplicationFrequencyInMinutes = $ReplicationFrequencyInMinutes
}
""", """
try { $null = Check present $true; throw 'expected guard' }
catch { if ($_.Exception.Message -notlike 'At least two*') { throw } }
$s | Add-Member -NotePropertyName allow_single_site -NotePropertyValue $true
""" + CYCLE)
    assert spec(LINK).FIELDS["allow_single_site"] == "bool"
    read, plan, apply, repeat = out["results"]
    assert plan == apply and not repeat["changes"]
    assert read["current"]["sites_excluded"] == []
    assert repeat["current"]["sites_excluded"] == ["B"]
    assert out["writes"] == [{"members": {"Remove": ["CN=B"]},
                              "clear": ["description", "options"], "minutes": 20}]


@pytest.mark.parametrize("slug", [NET, LINK])
def test_replication_reject_foreign_site(slug):
    out = probe(slug, """
$s = [pscustomobject]@{name='L';site='Branch';sites_included=@('Branch')}
function Get-ADReplicationSubnet { [pscustomobject]@{Name='L';Site='CN=Other'} }
function Get-ADReplicationSiteLink { [pscustomobject]@{Name='L';SitesIncluded=@('CN=Other')} }
function Get-ADReplicationSite { [pscustomobject]@{Name='Branch';DistinguishedName='CN=Branch'} }
""", """
$results = 'unexpected success'
try { $null = Check present $true }
catch { $results = $_.Exception.Message }
""")
    assert out == {"results": "Unexpected site reference", "writes": []}


def test_freshness_uint32_and_invalid_snapshot():
    out = probe(DC, """
$s = [pscustomobject]@{is_single_instance='Yes';content_freshness=4294967295}
$row = [pscustomobject]@{MaxOfflineTimeInDays=0}
function Get-CimInstance { $row }
function Set-CimInstance($InputObject,$Property) {
    if ($Property.MaxOfflineTimeInDays -isnot [uint32]) { throw 'not UInt32' }
    $script:writes += $Property.MaxOfflineTimeInDays
    $InputObject.MaxOfflineTimeInDays = $Property.MaxOfflineTimeInDays
}
""", CYCLE + """
$s = [pscustomobject]@{is_single_instance='Yes'}
$results += (Check present $true)
foreach ($bad in @($null, @($row,$row), [pscustomobject]@{MaxOfflineTimeInDays=$null})) {
    $row = $bad
    try { $null = Check present $true; throw 'unexpected success' }
    catch { if ($_.Exception.Message -notlike 'Expected a single DFSR*') { throw } }
}
""")
    read, plan, apply, repeat, omitted = out["results"]
    assert read["current"]["content_freshness"] == 0
    assert plan == apply and repeat == omitted and not repeat["changes"]
    assert out["writes"] == [2**32 - 1]
