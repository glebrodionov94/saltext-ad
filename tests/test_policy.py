"""Offline policy contracts. No AD modules or live drives."""

import base64
import importlib
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "src/saltext/ad/resources"
DOMAIN = "domain_default_password_policy"
FINE = "fine_grained_password_policy"
ACE = "object_permission_entry"
KDS = "kds_key"


def contract(slug, bad, ensure="present"):
    module = importlib.import_module("saltext.ad.resources." + slug)
    module.validate(module.EXAMPLE.copy(), "present")
    with pytest.raises(ValueError):
        module.validate({**module.EXAMPLE, **bad}, ensure)


def exercise(slug, scenario):
    if not shutil.which("powershell.exe"):
        pytest.skip("Windows PowerShell required")
    body = (ROOT / (slug + ".ps1")).read_text(encoding="utf-8")
    source = (
        """
$ErrorActionPreference='Stop'
Import-Module Microsoft.PowerShell.Utility
$PSModuleAutoLoadingPreference='None'
function Import-Module {}
function Has($key) { $s.psobject.Properties.Name -contains $key }
function Credential($value) { $value.password }
$ensure='present'; $apply=$false; $script:writes=0
function Invoke-Policy {
"""
        + body
        + """
}
function Check($condition) { if (!$condition) { throw 'failed assertion' } }
"""
        + scenario
    )
    encoded = base64.b64encode(source.encode("utf-16le")).decode()
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert not result.stdout


def test_effective_policy_source_and_conflict():
    exercise(
        "_resultant_password_policy",
        r"""
$ensure='get'; $s=[pscustomobject]@{user_name='ada';domain_name='example.test'}
$person=@{SamAccountName='ada';ObjectClass='user';ObjectGUID=[guid]::NewGuid()}
$default=@{MinPasswordLength=7;PasswordHistoryCount=10;ComplexityEnabled=$true;
    ReversibleEncryptionEnabled=$false;LockoutThreshold=0;LockoutDuration=[timespan]::Zero;
    LockoutObservationWindow=[timespan]::Zero;MinPasswordAge=[timespan]::Zero;MaxPasswordAge=[timespan]::FromDays(30)}
function Get-ADDomain { @{DNSRoot='example.test'} }
function Get-ADUser { $person }
function Get-ADDefaultDomainPasswordPolicy { $default }
function Get-ADUserResultantPasswordPolicy { if ($selected) { $selected } }
$p=Invoke-Policy; Check ($p.current.source -eq 'domain_default' -and $p.current.min_password_length -eq 7)
$selected=$default.Clone(); $selected.Name='Direct'; $selected.Precedence=90
$selected.DistinguishedName='CN=Direct,DC=example,DC=test'; $selected.MinPasswordLength=14
$failed=$false; try { $null=Invoke-Policy } catch { $failed=$_.Exception.Message -eq 'Inconsistent resultant policy' }
Check ($failed)
$person['msDS-ResultantPSO']=$selected.DistinguishedName
$p=Invoke-Policy; Check ($p.current.source -eq 'fine_grained' -and $p.current.min_password_length -eq 14)
$selected=$null; $failed=$false
try { $null=Invoke-Policy } catch { $failed=$_.Exception.Message -eq 'Inconsistent resultant policy' }
Check ($failed)
""",
    )


def test_domain():
    contract(DOMAIN, {"lockout_duration": -1})
    exercise(
        DOMAIN,
        r"""
$s=[pscustomobject]@{domain_name='example.test'; domain_controller='dc'; credential=@{password='marker'};
    lockout_duration=30; complexity_enabled=$false; lockout_threshold=0}
$span=[timespan]::FromDays(1)
$row=@{LockoutDuration=$span; LockoutObservationWindow=$span; MaxPasswordAge=$span;
    MinPasswordAge=$span; ComplexityEnabled=$true; LockoutThreshold=1; MinPasswordLength=12;
    PasswordHistoryCount=10; ReversibleEncryptionEnabled=$false}
function Get-ADDefaultDomainPasswordPolicy($Identity,$Server,$Credential) {
    Check ($Identity -eq 'example.test' -and $Server -eq 'dc' -and $Credential -eq 'marker'); $row
}
function Set-ADDefaultDomainPasswordPolicy($LockoutDuration,$ComplexityEnabled,$LockoutThreshold,$MinPasswordLength) {
    Check ($null -eq $MinPasswordLength -and $LockoutDuration.TotalMinutes -eq 30)
    $script:writes++; $row.LockoutDuration=$LockoutDuration
    $row.ComplexityEnabled=$ComplexityEnabled; $row.LockoutThreshold=$LockoutThreshold
}
$ensure='get'; $p=Invoke-Policy; Check (!$p.changes.Count -and $p.current.lockout_threshold -eq 1)
$ensure='present'; $p=Invoke-Policy
Check ($p.changes.lockout_duration.old -eq 1440 -and $writes -eq 0 -and $p.changes.Count -eq 3)
Check (($p | ConvertTo-Json -Depth 6) -notmatch 'marker')
$apply=$true; $p=Invoke-Policy; Check ($p.current.complexity_enabled)
Check ((Invoke-Policy).changes.Count -eq 0 -and $writes -eq 1)
$row.LockoutDuration=[timespan]::FromSeconds(1820)
Check ((Invoke-Policy).changes.Count -eq 0 -and $writes -eq 1)
$s.lockout_duration=0; $apply=$false; $p=Invoke-Policy
Check ($p.current.lockout_duration -eq 30 -and $p.changes.lockout_duration.new -eq 0)
function Get-ADDefaultDomainPasswordPolicy { throw 'denied' }
try { Invoke-Policy; throw 'unexpected success' } catch { Check ($_.Exception.Message -eq 'denied') }
""",
    )


def test_fine():
    contract(FINE, {"subjects": ["Admin", "ADMIN"]})
    contract(FINE, {"min_password_age": "24:00:00"})
    contract(FINE, {"precedence": 0})
    exercise(
        FINE,
        r"""
$s=[pscustomobject]@{name='Test'; precedence=10; subjects=@('alice'); min_password_age='01.00:00:00'}
$store=@{members=@(); policy=$null}
function Get-ADFineGrainedPasswordPolicy($Filter,$Properties) { if ($store.policy) { $store.policy } }
function Get-ADFineGrainedPasswordPolicySubject { $store.members }
$person=@{SamAccountName='alice';ObjectClass='user';DistinguishedName='CN=Alice,DC=example'}
function Get-ADObject($Filter) { if ($label -eq 'alice') { $person } }
$apply=$true; $s.subjects=@('missing'); $refused=$false
try { $null=Invoke-Policy } catch { $refused=$_.Exception.Message -eq 'Missing or ambiguous policy subject' }
Check ($refused -and !$writes); $s.subjects=@('alice'); $apply=$false
function New-ADFineGrainedPasswordPolicy($Name,$Precedence,$MinPasswordAge,$ReversibleEncryptionEnabled,[switch]$PassThru) {
    Check ($false -eq $ReversibleEncryptionEnabled)
    Check ($MinPasswordAge.TotalDays -eq 1 -and $Name -eq 'Test'); $script:writes++
    $store.policy=@{Name=$Name; Precedence=$Precedence; MinPasswordAge=$MinPasswordAge;
        ProtectedFromAccidentalDeletion=$true; DistinguishedName='CN=Test,DC=example';
        ComplexityEnabled=$true; ReversibleEncryptionEnabled=$false; LockoutDuration=$MinPasswordAge;
        LockoutObservationWindow=$MinPasswordAge; MaxPasswordAge=$MinPasswordAge; LockoutThreshold=1;
        MinPasswordLength=12; PasswordHistoryCount=10}
    if ($PassThru) { $store.policy }
}
function Add-ADFineGrainedPasswordPolicySubject($Subjects,$Identity) { Check ($Identity -eq $store.policy.DistinguishedName); Check ($Subjects[0] -eq $person.DistinguishedName); $store.members=@($person); $script:writes++ }
function Remove-ADFineGrainedPasswordPolicySubject($Subjects) {
    Check ($Subjects.Count -eq 1 -and $Subjects[0] -eq $person.DistinguishedName); $script:writes++; $store.members=@()
}
function Set-ADFineGrainedPasswordPolicy($Precedence,$ProtectedFromAccidentalDeletion) {
    $script:writes++
    if ($Precedence) { $store.policy.Precedence=$Precedence }
    else { Check ($false -eq $ProtectedFromAccidentalDeletion); $store.policy.ProtectedFromAccidentalDeletion=$false }
}
function Remove-ADFineGrainedPasswordPolicy { $script:writes++; $store.policy=$null }
$ensure='present'; Check (((Invoke-Policy).changes.precedence | ConvertTo-Json -Compress) -match '"old":null')
$ensure='get'; $p=Invoke-Policy; Check (!$p.changes.Count -and $null -eq $p.current)
$ensure='present'; Check ((Invoke-Policy).changes.ensure.new -eq 'present' -and !$writes)
Check ($false -eq (Invoke-Policy).changes.reversible_encryption_enabled.new)
$s | Add-Member -NotePropertyName reversible_encryption_enabled -NotePropertyValue $true
Check ($true -eq (Invoke-Policy).changes.reversible_encryption_enabled.new)
$s.PSObject.Properties.Remove('reversible_encryption_enabled')
$apply=$true; $null=Invoke-Policy; $s.subjects=@('ALICE')
$store.policy.ReversibleEncryptionEnabled=$true
Check ((Invoke-Policy).changes.Count -eq 0 -and $writes -eq 2)
$s.precedence=2; $s.subjects=@(); $p=Invoke-Policy
Check ($p.changes.subjects.old[0] -eq 'alice' -and (Invoke-Policy).changes.Count -eq 0 -and $writes -eq 4)
$ensure='absent'; $refused=$false
try { $null=Invoke-Policy } catch { $refused=$true }
Check ($refused -and $writes -eq 4)
$s=[pscustomobject]@{name='Test';remove_protection=$true}; $null=Invoke-Policy
Check ((Invoke-Policy).changes.Count -eq 0 -and $writes -eq 6)
""",
    )


def test_ace():
    contract(ACE, {"active_directory_rights": ["Invalid"]})
    contract(ACE, {"active_directory_rights": []})
    contract(ACE, {"active_directory_security_inheritance": "None"})
    contract(ACE, {"path": "AD:\\OU=Test,DC=example"})
    exercise(
        ACE,
        r"""
$empty=[guid]::Empty
$s=[pscustomobject]@{path='OU=Test,DC=example'; identity_reference='S-1-5-32-544';
    active_directory_rights=@('ReadProperty','WriteProperty'); access_control_type='Allow';
    object_type=$empty.ToString(); inherited_object_type='computer'; active_directory_security_inheritance='Descendents'}
$store=@{acl=[System.DirectoryServices.ActiveDirectorySecurity]::new()}
$sid=[System.Security.Principal.SecurityIdentifier]::new($s.identity_reference)
$store.acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($sid,'Delete','Deny'))
$store.acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($sid,'ListChildren','Allow'))
function Get-ADRootDSE { @{schemaNamingContext='CN=Schema'} }
function Get-ADObject($SearchBase,$LDAPFilter) {
    Check ($SearchBase -eq 'CN=Schema' -and $LDAPFilter.Contains('computer'))
    @{schemaIDGUID=([guid]'bf967a86-0de6-11d0-a285-00aa003049e2').ToByteArray()}
}
$drive=@{Provider=@{Name='ActiveDirectory'}; Root='//RootDSE/'}
function Get-PSDrive { $drive }
function Get-Acl($Path) { Check ($Path -eq ('AD:\'+$s.path)); $store.acl }
$s.path='OU=Test*,DC=example'; $blocked=$false
try { $null=Invoke-Policy } catch { $blocked=$_.Exception.Message -eq 'Unsafe AD provider path' }
Check ($blocked -and !$writes); $s.path='OU=Test,DC=example'
function Set-Acl($Path,$AclObject) { Check ($Path -eq ('AD:\'+$s.path)); $script:writes++; $store.acl=$AclObject }
$ensure='get'; $p=Invoke-Policy; Check (!$p.changes.Count -and $null -eq $p.current)
$ensure='present'; Check ((Invoke-Policy).changes.ensure.new -eq 'present' -and !$writes)
$apply=$true; $null=Invoke-Policy; $s.active_directory_rights=@('WriteProperty','ReadProperty')
Check ((Invoke-Policy).changes.Count -eq 0 -and $writes -eq 1)
$s.active_directory_rights=@('ReadProperty'); $p=Invoke-Policy
Check ($p.changes.active_directory_rights.old.Count -eq 2 -and (Invoke-Policy).changes.Count -eq 0 -and $writes -eq 2)
$ensure='absent'; $null=Invoke-Policy; Check ((Invoke-Policy).changes.Count -eq 0 -and $writes -eq 3)
Check ($store.acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]).Count -eq 2)
$drive.Provider.Name='FileSystem'
function Refused { try { $null=Invoke-Policy } catch { return $true }; return $false }
Check (Refused)
$drive.Provider.Name='ActiveDirectory'
$ensure='present'; $s.active_directory_security_inheritance='None'
Check (Refused); Check ($writes -eq 3)
function Get-Acl { throw [System.Management.Automation.ItemNotFoundException]::new() }
$ensure='absent'; Check (!(Invoke-Policy).changes.Count -and $writes -eq 3)
$ensure='get'; Check ($null -eq (Invoke-Policy).current)
$ensure='present'; Check (Refused)
function Get-Acl { throw 'denied' }
$ensure='absent'; Check (Refused)
""",
    )


def test_kds():
    contract(KDS, {"effective_time": "2031-02-29T00:00:00Z"})
    contract(KDS, {"effective_time": "2031-02-01T00:00:00"})
    exercise(
        KDS,
        r"""
$s=[pscustomobject]@{effective_time='2001-01-01T00:00:00Z';allow_unsafe_effective_time=$false;force_remove=$false}
$store=@{keys=@()}
function Get-CimInstance { @{ProductType=2} }
function Get-ADRootDSE { @{configurationNamingContext='CN=Configuration,DC=test'} }
function Get-KdsRootKey { if (!$store.keys.Count) { return $null }; $store.keys }
function Get-ADObject($SearchBase,$LDAPFilter) {
    Check ($SearchBase -eq 'CN=Configuration,DC=test' -and $LDAPFilter -eq '(objectClass=msKds-ProvRootKey)')
    if ($store.hidden) { @{Name='hidden'} }
}
function Add-KdsRootKey($EffectiveTime) {
    Check ($EffectiveTime.Kind -eq 'Utc'); $script:writes++
    $store.keys=@(@{KeyId=[guid]::NewGuid(); EffectiveTime=$EffectiveTime.ToLocalTime();
        CreationTime=$EffectiveTime; RootKeyData='marker'})
}
function Remove-ADObject($Identity) {
    Check ($Identity.EndsWith('CN=Configuration,DC=test') -and $Identity.Contains($store.keys[0].KeyId.ToString()))
    $script:writes++; $store.keys=@()
}
function Refused { try { $null=Invoke-Policy } catch { return $true }; return $false }
Check (Refused); $s.allow_unsafe_effective_time=$true
$store.hidden=$true; Check (Refused); $store.hidden=$false
$ensure='get'; $p=Invoke-Policy; Check (!$p.changes.Count -and $null -eq $p.current)
$ensure='present'; Check ((Invoke-Policy).changes.ensure.new -eq 'present' -and !$writes)
$apply=$true; $null=Invoke-Policy; $p=Invoke-Policy
Check (!$p.changes.Count -and $writes -eq 1 -and ($p | ConvertTo-Json) -notmatch 'marker')
$ensure='absent'; Check (Refused); $s.force_remove=$true
$store.keys+=@($store.keys[0]); Check (Refused); Check ($writes -eq 1)
$store.keys=@($store.keys[0]); $null=Invoke-Policy
Check (!(Invoke-Policy).changes.Count -and $writes -eq 2)
""",
    )


@pytest.mark.parametrize("slug", [DOMAIN, FINE, ACE, KDS])
def test_selectors(slug):
    from saltext.ad import engine

    module = importlib.import_module("saltext.ad.resources." + slug)
    selector = {key: module.EXAMPLE[key] for key in module.KEYS}
    engine.validate(module, selector, "get")
    engine.validate(module, module.EXAMPLE, "present")
    if module.ABSENT:
        engine.validate(module, selector, "absent")
    else:
        with pytest.raises(engine.Invalid):
            engine.validate(module, selector, "absent")
    with pytest.raises(engine.Invalid):
        engine.validate(module, {}, "get")


def test_fine_clear_and_timespan():
    from saltext.ad import engine
    from saltext.ad.resources import fine_grained_password_policy as fine

    settings = dict(fine.EXAMPLE, description="", display_name="")
    for value in (
        "1",
        "1:30",
        "00:30:00",
        "01:00:00",
        "1:02:03:04.5",
        "10675199.00:00:00",
    ):
        engine.validate(fine, dict(settings, min_password_age=value), "present")
    for value in ("10675199.00:00:01", "00:60", "-1", "1:24:30:01"):
        with pytest.raises(engine.Invalid):
            engine.validate(fine, dict(fine.EXAMPLE, min_password_age=value), "present")
    exercise(
        FINE,
        r"""
$s=[pscustomobject]@{name='Test'; precedence=10; description=''; display_name='';
    lockout_duration='1:30'; max_password_age='42'; min_password_age='1:02:03:04.5'}
$span=[timespan]::FromMinutes(90)
$row=@{Name='Test'; Precedence=10; Description='previous'; MinPasswordAge=$span;
    ProtectedFromAccidentalDeletion=$false; DistinguishedName='CN=Test,DC=example';
    ComplexityEnabled=$true; ReversibleEncryptionEnabled=$false; LockoutDuration=$span;
    LockoutObservationWindow=$span; MaxPasswordAge=[timespan]::FromDays(42); LockoutThreshold=1;
    MinPasswordLength=12; PasswordHistoryCount=10}
function Get-ADFineGrainedPasswordPolicy { $row }
function Get-ADFineGrainedPasswordPolicySubject {}
function Set-ADFineGrainedPasswordPolicy($Clear,$MinPasswordAge) {
    Check ($Clear.Count -eq 1 -and $Clear[0] -eq 'description' -and $MinPasswordAge.Milliseconds -eq 500)
    $script:writes++; $row.Description=$null; $row.MinPasswordAge=$MinPasswordAge
}
$p=Invoke-Policy; Check (!$writes -and $p.changes.Count -eq 2)
$apply=$true; $null=Invoke-Policy; Check (!(Invoke-Policy).changes.Count -and $writes -eq 1)
""",
    )


def test_kds_time_and_last_key():
    from saltext.ad import engine
    from saltext.ad.resources import kds_key as spec

    engine.validate(spec, {"effective_time": "2031-02-01T00:00:00.1234567Z"}, "get")
    engine.validate(
        spec, {"effective_time": "1/1/2030 13:00", "time_format": "local"}, "absent"
    )
    exercise(
        KDS,
        r"""
$s=[pscustomobject]@{effective_time='1/1/2030 13:00'; time_format='local'}
$when=[datetime]::new(2030,1,1,13,0,0,[DateTimeKind]::Local)
$one=@{KeyId=[guid]::NewGuid(); EffectiveTime=$when; CreationTime=$when; RootKeyData='marker'}
$other=@{KeyId=$one.KeyId; EffectiveTime=$when.AddSeconds(1); CreationTime=$when}
function Get-CimInstance { @{ProductType=2} }
function Get-ADRootDSE { @{configurationNamingContext='CN=Configuration,DC=test'} }
function Get-KdsRootKey { $one }
function Remove-ADObject { $script:writes++ }
$ensure='get'; $p=Invoke-Policy
Check ($p.current.key_id -eq $one.KeyId -and $p.current.effective_time -eq $when.ToUniversalTime().ToString('s')+'Z')
$one.EffectiveTime=$when.AddTicks(1)
$s=[pscustomobject]@{effective_time=$when.ToUniversalTime().AddTicks(1).ToString('o')}
Check ((Invoke-Policy).current.effective_time -eq $s.effective_time)
function Get-KdsRootKey { $one; $other }
$ensure='absent'; $apply=$true; $blocked=$false
try { $null=Invoke-Policy } catch { $blocked=$true }
Check ($blocked -and !$writes)
$other.KeyId=[guid]::NewGuid(); $null=Invoke-Policy; Check ($writes -eq 1)
$script:reads=0
function Get-KdsRootKey { $script:reads++; $one; if ($reads -eq 1) { $other } }
$blocked=$false
try { $null=Invoke-Policy } catch { $blocked=$true }
Check ($blocked -and $writes -eq 1)
""",
    )


@pytest.mark.parametrize("subject_format", ["name", "sam_account_name"])
def test_fine_subject_name_scope(subject_format):
    from saltext.ad import engine
    from saltext.ad.resources import fine_grained_password_policy as fine

    engine.validate(fine, {"name": "Test", "subject_format": subject_format}, "get")
    exercise(
        FINE,
        f"$format='{subject_format}'\n"
        + r"""
$team = if ($format -eq 'name') { 'Red Team' } else { 'red' }
$s=[pscustomobject]@{name='Test'; precedence=10; subject_format=$format; subjects=@($team); domain_controller='dc'}
$span=[timespan]::FromMinutes(90)
$row=@{Name='Test'; Precedence=10; MinPasswordAge=$span;
    ProtectedFromAccidentalDeletion=$false; DistinguishedName='CN=Test,DC=example';
    ComplexityEnabled=$true; ReversibleEncryptionEnabled=$false; LockoutDuration=$span;
    LockoutObservationWindow=$span; MaxPasswordAge=[timespan]::FromDays(42); LockoutThreshold=1;
    MinPasswordLength=12; PasswordHistoryCount=10}
$principal=@{Name='Red Team'; DistinguishedName='CN=Red Team,DC=example'; SamAccountName='red'; ObjectClass='group'}
$store=@{members=@(); choices=@($principal)}
function Get-ADFineGrainedPasswordPolicy { if ($exists) { $row } }
function Get-ADFineGrainedPasswordPolicySubject { $store.members }
function Get-ADObject($Server,$Filter,$Properties) {
    Check ($Server -eq 'dc' -and $Filter)
    if ($label -eq 'alice') {
        return @{Name='alice';SamAccountName='alice';ObjectClass='user';DistinguishedName='CN=Alice,DC=example'}
    }
    $script:requested=$Properties
    $store.choices
}
function New-ADFineGrainedPasswordPolicy { $script:writes++ }
function Set-ADFineGrainedPasswordPolicy { $script:writes++ }
function Add-ADFineGrainedPasswordPolicySubject($Subjects,$Server) {
    $script:writes++
    Check ($Server -eq 'dc' -and $Subjects[0] -eq $principal.DistinguishedName)
    $store.members=@($principal)
}
function Remove-ADFineGrainedPasswordPolicySubject($Subjects) {
    $script:writes++; Check ($Subjects[0] -eq $principal.DistinguishedName); $store.members=@()
}
$s.subjects=@('alice',$team); $s.precedence=20
foreach ($exists in $false,$true) {
    foreach ($apply in $false,$true) {
        # Missing, domain local security, universal security, global distribution.
        foreach ($type in $null,0x80000004,0x80000008,2) {
            if ($null -ne $type) { $principal.groupType=$type }
            $blocked=$false
            try { $null=Invoke-Policy } catch { $blocked=$_.Exception.Message -eq 'Policy subject must be a global security group' }
            Check ($blocked -and !$writes)
            Check ($requested -contains 'groupType')
            $principal.Remove('groupType')
        }
    }
}
$exists=$true; $apply=$false; $s.precedence=10; $s.subjects=@($team)
$principal.groupType=0x80000002
Check ((Invoke-Policy).changes.subjects.new[0] -eq $team -and !$writes)
$apply=$true; $null=Invoke-Policy; Check (!(Invoke-Policy).changes.Count -and $writes -eq 1)
$store.choices+=@($principal); $blocked=$false
try { $null=Invoke-Policy } catch { $blocked=$true }
Check ($blocked -and $writes -eq 1)
$s.subjects=@(); $null=Invoke-Policy; Check (!(Invoke-Policy).changes.Count -and $writes -eq 2)
""",
    )


def test_dsc_timespan():
    from saltext.ad import engine

    spec = importlib.import_module("saltext.ad.resources." + FINE)
    engine.validate(
        spec,
        {**spec.EXAMPLE, "duration_format": "dsc", "lockout_duration": "00:12:34,5"},
        "present",
    )
    exercise(
        FINE,
        r"""
[System.Threading.Thread]::CurrentThread.CurrentCulture=[cultureinfo]'fr-FR'
function Get-ADFineGrainedPasswordPolicy {}
function New-ADFineGrainedPasswordPolicy { $script:writes++ }
$s=[pscustomobject]@{name='Test'; precedence=10; duration_format='dsc'; lockout_duration='00:12:34,5'; lockout_observation_window='00:12:34,5'; min_password_age='00:12:34,5'; max_password_age='00:12:34,5'}
$p=Invoke-Policy
foreach ($key in 'min_password_age','max_password_age','lockout_duration','lockout_observation_window') {
    Check ($p.changes[$key].new -eq '00:12:34.5000000')
}
$apply=$true
foreach($bad in '-00:01:00','10675199.00:00:01','invalid') {
    $s.min_password_age=$bad
    $failed=$false
    try { $null=Invoke-Policy } catch { $failed=$true }
    Check ($failed -and !$writes)
}
""",
    )


def test_dsc_datetime():
    from saltext.ad import engine

    spec = importlib.import_module("saltext.ad.resources." + KDS)
    engine.validate(
        spec,
        {"effective_time": "January 15, 2035 11:15 AM", "time_format": "dsc"},
        "get",
    )
    exercise(
        KDS,
        r"""
[System.Threading.Thread]::CurrentThread.CurrentCulture=[cultureinfo]'en-US'
$s=[pscustomobject]@{effective_time='January 15, 2035 11:15 AM'; time_format='dsc'}
function Get-CimInstance { @{ProductType=2} }
function Get-ADRootDSE { @{configurationNamingContext='CN=Configuration,DC=example'} }
function Get-KdsRootKey { @{KeyId='99999999-1111-2222-3333-444444444444'; CreationTime=[datetime]'2035-01-01';EffectiveTime=[datetime]'2035-01-15T11:15:00'} }
$ensure='get'; $p=Invoke-Policy
Check ($p.current.key_id -eq '99999999-1111-2222-3333-444444444444' -and !$p.changes.Count)
""",
    )


def test_kds_member_server():
    exercise(
        KDS,
        r"""
$s=[pscustomobject]@{effective_time='2035-01-15T11:15:00Z'}
$ensure='get'; $script:reads=0
function Get-CimInstance { @{ProductType=3} }
function Get-ADDomain($Identity) {
    if ($Identity -eq 'root.test') { return @{DomainSID='S-1-5-21-1-2-3'} }
    @{DomainSID='S-1-5-21-4-5-6'; Forest='root.test'}
}
function Get-KdsRootKey { $script:reads++ }
function New-Object($TypeName,$ArgumentList) {
    Check ($TypeName -eq 'System.Security.Principal.WindowsPrincipal')
    $principal=[pscustomobject]@{}
    $principal | Add-Member -MemberType ScriptMethod -Name IsInRole -Value {param($sid) $sid.Value -eq $script:role}
    $principal
}
foreach($role in 'S-1-5-21-4-5-6-512','S-1-5-21-1-2-3-519') { $script:role=$role; $null=Invoke-Policy }
Check ($reads -eq 2)
$script:role='S-1-5-21-1-2-3-512'; $refused=$false
try { $null=Invoke-Policy } catch { $refused=$true }
Check ($refused -and $reads -eq 2)
""",
    )
