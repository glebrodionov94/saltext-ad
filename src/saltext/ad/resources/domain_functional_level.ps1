Import-Module ActiveDirectory
$row = Get-ADDomain -Identity $s.domain_identity
$mode = [string]$row.DomainMode
if (-not $mode) { throw 'Missing functional level' }
$current = @{domain_identity=$s.domain_identity; domain_mode=$mode}
$changes = @{}
if ($ensure -eq 'present' -and $mode -ne $s.domain_mode) {
    $levels = @('Windows2000Domain','Windows2003InterimDomain','Windows2003Domain',
        'Windows2008Domain','Windows2008R2Domain','Windows2012Domain','Windows2012R2Domain',
        'Windows2016Domain','Windows2025Domain')
    $oldRank = $levels.IndexOf($mode)
    $newRank = $levels.IndexOf($s.domain_mode)
    if ($oldRank -lt 0 -or $newRank -lt 0) { throw 'Unknown functional level' }
    if ($oldRank -gt $newRank) {
        if ($s.allow_raise -or $s.lower_from -cne $mode) { throw 'Rollback source not authorised' }
    } elseif (!$s.allow_raise -or $s.lower_from) { throw 'Increase not authorised' }
    $changes.domain_mode = @{old=$mode; new=$s.domain_mode}
    if ($apply) {
        $null = Set-ADDomainMode -Identity $s.domain_identity -DomainMode $s.domain_mode -Confirm:$false
    }
}
@{current=$current; changes=$changes}
