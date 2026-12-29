Import-Module ActiveDirectory
$targetName = $s.name
$found = @(Get-ADReplicationSiteLink -Filter { Name -eq $targetName } -Properties Description,Options)
if ($found.Count -gt 1 -or ($found.Count -and $found[0].Name -ne $targetName)) {
    throw 'Unexpected replication object selection'
}
$entry = $found[0]
$current = $null
$changes = @{}
$bits = @{option_change_notification=1; option_two_way_sync=2; option_disable_compression=4}
$rawOptions = @($entry.Options)
if ($rawOptions.Count -gt 1) { throw 'Ambiguous site link options' }
$initialOptions = [int]$rawOptions[0]
$options = $initialOptions
$members = @()
$dns = @{}
if ($entry) {
    foreach ($dn in $entry.SitesIncluded) {
        $resolved = @(Get-ADReplicationSite -Identity $dn)
        if ($resolved.Count -ne 1 -or $resolved[0].DistinguishedName -ne $dn) {
            throw 'Unexpected site reference'
        }
        $cn = $resolved[0].Name
        if (-not $cn -or $dns.ContainsKey($cn)) { throw 'Unresolved or duplicate linked site' }
        $members += $cn
        $dns[$cn] = $dn
    }
    $current = @{
        name=$entry.Name; description=[string]$entry.Description; cost=$entry.Cost
        replication_frequency_in_minutes=$entry.ReplicationFrequencyInMinutes
        sites_included=$members
    }
    if (Has 'sites_excluded') {
        $current.sites_excluded = @(foreach ($candidate in $s.sites_excluded) {
            if ($candidate -notin $members) { $candidate }
        })
    }
    foreach ($key in $bits.Keys) { $current[$key] = [bool]($options -band $bits[$key]) }
}
if ($ensure -eq 'present') {
    if (-not $entry) { $changes.ensure = @{old='absent'; new='present'} }
    $params = @{}
    $clear = @()
    $fields = @{cost='Cost'; replication_frequency_in_minutes='ReplicationFrequencyInMinutes'}
    foreach ($key in $fields.Keys) {
        if ((Has $key) -and $current.$key -ne $s.$key) {
            $changes[$key] = @{old=$current.$key; new=$s.$key}
            $params[$fields[$key]] = $s.$key
        }
    }
    if ((Has 'description') -and [string]$current.description -ne $s.description) {
        $changes.description = @{old=[string]$current.description; new=$s.description}
        if ($s.description) { $params.Description = $s.description }
        else { $clear += 'description' }
    }
    foreach ($key in $bits.Keys) {
        $old = [bool]($options -band $bits[$key])
        if ((Has $key) -and $old -ne $s.$key) {
            $changes[$key] = @{old=$old; new=$s.$key}
            $options = $options -bxor $bits[$key]
        }
    }
    if ($options -ne $initialOptions) {
        if (-not $entry) { $params.OtherAttributes = @{options=$options} }
        elseif ($options) { $params.Replace = @{options=$options} }
        else { $clear += 'options' }
    }
    if ($clear.Count) { $params.Clear = $clear }

    $next = @()
    $remove = @()
    $add = @()
    foreach ($cn in $members) {
        if ($cn -in $s.sites_excluded) { $remove += $dns[$cn] }
        else { $next += $cn }
    }
    foreach ($cn in $s.sites_included) {
        if ($cn -notin $members) {
            $resolved = @(Get-ADReplicationSite -Identity $cn)
            if ($resolved.Count -ne 1) { throw 'Unexpected site reference' }
            $site = $resolved[0]
            if ($site.Name -ne $cn -or -not $site.DistinguishedName) { throw 'Unknown linked site' }
            $add += $site.DistinguishedName
            $next += $site.Name
        }
    }
    if (-not $entry -or $add.Count -or $remove.Count) {
        if ($next.Count -eq 0) { throw 'A link must retain at least one site' }
        if ($next.Count -eq 1 -and -not $s.allow_single_site) {
            throw 'At least two linked sites are required unless allow_single_site is set'
        }
        $changes.sites_included = @{old=$members; new=$next}
        if ($entry) {
            $delta = @{}
            if ($add.Count) { $delta.Add = [string[]]$add }
            if ($remove.Count) { $delta.Remove = [string[]]$remove }
            $params.SitesIncluded = $delta
        } else {
            $params.SitesIncluded = [string[]]$add
        }
    }
    if ($apply -and $changes.Count) {
        if ($entry) {
            $null = Set-ADReplicationSiteLink -Identity $entry.ObjectGUID @params
        } else {
            $null = New-ADReplicationSiteLink -Name $s.name @params
        }
    }
} elseif ($ensure -eq 'absent' -and $entry) {
    $changes.ensure = @{old='present'; new='absent'}
    if ($apply) { $null = Remove-ADReplicationSiteLink -Identity $entry.ObjectGUID -Confirm:$false }
}
@{current=$current; changes=$changes}
