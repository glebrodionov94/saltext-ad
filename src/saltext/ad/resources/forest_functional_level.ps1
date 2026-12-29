Import-Module ActiveDirectory
$row = Get-ADForest -Identity $s.forest_identity
$mode = [string]$row.ForestMode
if (-not $mode) { throw 'Missing functional level' }
$current = @{forest_identity=$s.forest_identity; forest_mode=$mode}
$changes = @{}
if ($ensure -eq 'present' -and $mode -ne $s.forest_mode) {
    $levels = @('Windows2000Forest','Windows2003InterimForest','Windows2003Forest',
        'Windows2008Forest','Windows2008R2Forest','Windows2012Forest','Windows2012R2Forest',
        'Windows2016Forest','Windows2025Forest')
    $oldRank = $levels.IndexOf($mode)
    $newRank = $levels.IndexOf($s.forest_mode)
    if ($oldRank -lt 0 -or $newRank -lt 0) { throw 'Unknown functional level' }
    if ($oldRank -gt $newRank) {
        if ($s.allow_raise -or $s.lower_from -cne $mode) { throw 'Rollback source not authorised' }
    } elseif (!$s.allow_raise -or $s.lower_from) { throw 'Increase not authorised' }
    $changes.forest_mode = @{old=$mode; new=$s.forest_mode}
    if ($apply) {
        $null = Set-ADForestMode -Identity $s.forest_identity -ForestMode $s.forest_mode -Confirm:$false
    }
}
@{current=$current; changes=$changes}
