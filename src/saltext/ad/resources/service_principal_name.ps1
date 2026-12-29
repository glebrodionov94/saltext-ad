Import-Module ActiveDirectory
$conn = @{}
if (Has 'domain_controller') { $conn.Server = $s.domain_controller }
if (Has 'credential') { $conn.Credential = Credential $s.credential }
$current = $null
$changes = @{}

function Escape-Ldap([string]$value) {
    $value.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29').Replace("`0",'\00')
}

$spn = $s.service_principal_name
$filter = '(servicePrincipalName=' + (Escape-Ldap $spn) + ')'
$owners = @(Get-ADObject @conn -LDAPFilter $filter -Properties SamAccountName)
$owners = @($owners | Sort-Object SamAccountName)
$seen = @{}
foreach ($owner in $owners) {
    if (!$owner.ObjectGUID -or !$owner.SamAccountName -or $seen.ContainsKey([string]$owner.ObjectGUID)) {
        throw 'Incomplete or duplicate owner identity'
    }
    $seen[[string]$owner.ObjectGUID] = $true
}
if ($owners.Count) {
    $current = @{service_principal_name=$spn; account=($owners.SamAccountName -join ';')}
}
$attribute = @{servicePrincipalName=$spn}
$remove = @()
$add = $null
if ($ensure -eq 'present') {
    $filter = '(sAMAccountName=' + (Escape-Ldap $s.account) + ')'
    $targets = @(Get-ADObject @conn -LDAPFilter $filter -Properties SamAccountName)
    if ($targets.Count -ne 1 -or !$targets[0].ObjectGUID -or $targets[0].SamAccountName -ne $s.account) {
        throw 'Missing or ambiguous target'
    }
    $target = $targets[0]
    if ($target.ObjectClass -notin 'user','computer','inetOrgPerson','msDS-ManagedServiceAccount',
        'msDS-GroupManagedServiceAccount','msDS-DelegatedManagedServiceAccount') {
        throw 'Invalid SPN target class'
    }
    $remove = @($owners | Where-Object { $_.ObjectGUID -ne $target.ObjectGUID })
    if ($remove.Count -and !$s.allow_reassign) { throw 'SPN already owned' }
    if (!$seen.ContainsKey([string]$target.ObjectGUID)) { $add = $target.ObjectGUID }
    elseif ($current.account -ne $s.account -and !$remove.Count) { throw 'Inconsistent SPN owner' }
    if (!$owners.Count) { $changes.ensure = @{old='absent'; new='present'} }
    if ($remove.Count -or $add) { $changes.account = @{old=$current.account; new=$s.account} }
} elseif ($ensure -eq 'absent' -and $owners.Count) {
    if ($owners.Count -gt 1 -and !$s.allow_reassign) { throw 'Duplicate SPN' }
    if ((Has 'account') -and ($owners.Count -ne 1 -or $current.account -ne $s.account)) {
        throw 'Unexpected SPN owner'
    }
    $changes.ensure = @{old='present'; new='absent'}
    $changes.account = @{old=$current.account; new=''}
    $remove = $owners
}
if ($apply) {
    foreach ($owner in $remove) {
        $null = Set-ADObject @conn -Identity $owner.ObjectGUID -Remove $attribute
    }
    if ($add) { $null = Set-ADObject @conn -Identity $add -Add $attribute }
}
@{current=$current; changes=$changes}
