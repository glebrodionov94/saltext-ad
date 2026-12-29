Import-Module ActiveDirectory
function Find-SiteByName($targetName) {
    $found = @(Get-ADReplicationSite -Filter { Name -eq $targetName } -Properties Description)
    if ($found.Count -gt 1 -or ($found.Count -and $found[0].Name -ne $targetName)) {
        throw 'Unexpected site selection'
    }
    if ($found.Count) { $found[0] }
}

$entry = Find-SiteByName $s.name
$current = $null
$changes = @{}
if ($entry) {
    $current = @{name=$entry.Name; description=[string]$entry.Description}
    if ($ensure -eq 'get' -and (Has 'rename_default_first_site_name')) {
        $current.rename_default_first_site_name = $s.rename_default_first_site_name
    }
}
if ($ensure -eq 'present') {
    $rename = $false
    if (-not $entry) {
        $changes.ensure = @{old='absent'; new='present'}
        if ($s.rename_default_first_site_name) {
            $entry = Find-SiteByName 'Default-First-Site-Name'
            if ($entry) {
                $rename = $true
                $changes.name = @{old=$entry.Name; new=$s.name}
            }
        }
    }
    $params = @{}
    if ((Has 'description') -and [string]$entry.Description -ne $s.description) {
        $changes.description = @{old=[string]$entry.Description; new=$s.description}
        if ($s.description) { $params.Description = $s.description }
        else { $params.Clear = 'description' }
    }
    if ($apply -and $changes.Count) {
        if (-not $entry) {
            $null = New-ADReplicationSite -Name $s.name @params
        } else {
            if ($rename) {
                $null = Rename-ADObject -Identity $entry.DistinguishedName -NewName $s.name -Confirm:$false
            }
            if ($params.Count) {
                $null = Set-ADReplicationSite -Identity $entry.ObjectGUID @params
            }
        }
    }
} elseif ($ensure -eq 'absent' -and $entry) {
    $changes.ensure = @{old='present'; new='absent'}
    if ($apply) { $null = Remove-ADReplicationSite -Identity $entry.ObjectGUID -Confirm:$false }
}
@{current=$current; changes=$changes}
