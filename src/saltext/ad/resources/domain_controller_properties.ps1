Import-Module CimCmdlets
$rows = @(Get-CimInstance -Namespace 'ROOT/MicrosoftDfs' -ClassName DfsrMachineConfig)
if ($rows.Count -ne 1 -or $null -eq $rows[0].MaxOfflineTimeInDays) {
    throw 'Expected a single DFSR machine configuration'
}
$current = @{is_single_instance='Yes'; content_freshness=[uint32]$rows[0].MaxOfflineTimeInDays}
$changes = @{}
if ($ensure -eq 'present' -and (Has 'content_freshness') -and
    $current.content_freshness -ne $s.content_freshness) {
    $changes.content_freshness = @{old=$current.content_freshness; new=$s.content_freshness}
    if ($apply) {
        $props = @{MaxOfflineTimeInDays=[uint32]$s.content_freshness}
        $null = Set-CimInstance -InputObject $rows[0] -Property $props
    }
}
@{current=$current; changes=$changes}
