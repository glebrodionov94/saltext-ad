Import-Module ActiveDirectory
$targetName = $s.name
$found = @(Get-ADReplicationSubnet -Filter { Name -eq $targetName } -Properties Description,Location)
if ($found.Count -gt 1 -or ($found.Count -and $found[0].Name -ne $targetName)) {
    throw 'Unexpected replication object selection'
}
$entry = $found[0]
$current = $null
$changes = @{}
if ($entry) {
    $siteName = ''
    if ($entry.Site) {
        $resolved = @(Get-ADReplicationSite -Identity $entry.Site)
        if ($resolved.Count -ne 1 -or $resolved[0].DistinguishedName -ne $entry.Site) {
            throw 'Unexpected site reference'
        }
        $siteName = $resolved[0].Name
        if (-not $siteName) { throw 'Unresolved subnet site' }
    }
    $current = @{
        name=$entry.Name; site=$siteName
        description=[string]$entry.Description; location=[string]$entry.Location
    }
}
if ($ensure -eq 'present') {
    if (-not $entry) { $changes.ensure = @{old='absent'; new='present'} }
    $params = @{}
    if ($current.site -ne $s.site) {
        $resolved = @(Get-ADReplicationSite -Identity $s.site)
        if ($resolved.Count -ne 1) { throw 'Unexpected site reference' }
        $site = $resolved[0]
        if ($site.Name -ne $s.site -or -not $site.DistinguishedName) { throw 'Unknown site name' }
        $changes.site = @{old=$current.site; new=$site.Name}
        $params.Site = $site.DistinguishedName
    }
    $clear = @()
    foreach ($key in 'description','location') {
        if ((Has $key) -and [string]$current.$key -ne $s.$key) {
            $changes[$key] = @{old=[string]$current.$key; new=$s.$key}
            if ($s.$key) { $params[$key] = $s.$key }
            else { $clear += $key }
        }
    }
    if ($clear.Count) { $params.Clear = $clear }
    if ($apply -and $changes.Count) {
        if ($entry) {
            $null = Set-ADReplicationSubnet -Identity $entry.ObjectGUID @params
        } else {
            $null = New-ADReplicationSubnet -Name $s.name @params
        }
    }
} elseif ($ensure -eq 'absent' -and $entry) {
    $changes.ensure = @{old='present'; new='absent'}
    if ($apply) { $null = Remove-ADReplicationSubnet -Identity $entry.ObjectGUID -Confirm:$false }
}
@{current=$current; changes=$changes}
