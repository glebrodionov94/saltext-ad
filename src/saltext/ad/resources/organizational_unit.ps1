Import-Module ActiveDirectory
$conn = @{}
if (Has 'domain_controller') { $conn.Server = $s.domain_controller }
if (Has 'credential') { $conn.Credential = Credential $s.credential }
$current = $null
$changes = @{}

function Escape-Ldap([string]$value) {
    $value.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29').Replace("`0",'\00')
}

$filter = '(name=' + (Escape-Ldap $s.name) + ')'
function Read-Target {
    Get-ADOrganizationalUnit @conn -SearchBase $s.path -SearchScope OneLevel `
    -LDAPFilter $filter -Properties Description,ProtectedFromAccidentalDeletion
}
try { $rows = @(Read-Target) }
catch {
    if ($ensure -eq 'present' -or $_.Exception.GetType().FullName -ne 'Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException') { throw }
    $rows = @()
}
$restored = $false
if (!$rows.Count -and $ensure -eq 'present' -and $s.restore_from_recycle_bin) {
    $deletedFilter = '(&(isDeleted=TRUE)(!(isRecycled=TRUE))' + `
        '(objectClass=organizationalUnit)(msDS-LastKnownRDN=' + (Escape-Ldap $s.name) + ')'+ `
        '(lastKnownParent=' + (Escape-Ldap $s.path) + ')' + ')'
    $deleted = @(Get-ADObject @conn -IncludeDeletedObjects -LDAPFilter $deletedFilter)
    if ($deleted.Count -gt 1) { throw 'Ambiguous recycle bin entry' }
    if ($deleted.Count) {
        $guid = $deleted[0].ObjectGUID
        if (!$guid) { throw 'Missing recovery identity' }
        $changes.ensure = @{old='absent'; new='present'}
        if (!$apply) { return @{current=$null; changes=$changes} }
        $null = Restore-ADObject @conn -Identity $guid -Confirm:$false
        $rows = @(Read-Target)
        if ($rows.Count -ne 1 -or $rows[0].ObjectGUID -ne $guid) { throw 'Restore not confirmed' }
        $restored = $true
    }
}
if ($rows.Count -gt 1) { throw 'Ambiguous OU' }
$ou = $rows[0]
if ($ou) {
    $parent = $ou.DistinguishedName -replace '^(?:\\.|[^,\\])+,', ''
    if (!$parent -or $parent -ne $s.path -or $ou.DistinguishedName -eq $parent) { throw 'Unexpected OU parent' }
    if (!$ou.ObjectGUID -or $ou.Name -ne $s.name -or $ou.ProtectedFromAccidentalDeletion -isnot [bool]) {
        throw 'Incomplete OU'
    }
    $current = @{
        name=$ou.Name; path=$s.path; distinguished_name=$ou.DistinguishedName
        description=[string]$ou.Description
        protected_from_accidental_deletion=$ou.ProtectedFromAccidentalDeletion
    }
}
if ($ensure -eq 'absent' -and $ou) {
    if ($ou.ProtectedFromAccidentalDeletion) {
        if (!(Has 'protected_from_accidental_deletion') -or $s.protected_from_accidental_deletion) { throw 'Protected OU' }
        $changes.protected_from_accidental_deletion = @{old=$true; new=$false}
        if ($apply) {
            $null = Set-ADOrganizationalUnit @conn -Identity $ou.ObjectGUID -ProtectedFromAccidentalDeletion $false
        }
    }
    $changes.ensure = @{old='present'; new='absent'}
    if ($apply) { $null = Remove-ADOrganizationalUnit @conn -Identity $ou.ObjectGUID -Confirm:$false }
} elseif ($ensure -eq 'present') {
    $params = @{}
    if (!$ou) {
        $changes.ensure = @{old='absent'; new='present'}
        $params.ProtectedFromAccidentalDeletion = $true
    }
    if ((Has 'protected_from_accidental_deletion') -and $current.protected_from_accidental_deletion -ne $s.protected_from_accidental_deletion) {
        $changes.protected_from_accidental_deletion = @{
            old=$current.protected_from_accidental_deletion; new=$s.protected_from_accidental_deletion
        }
        $params.ProtectedFromAccidentalDeletion = $s.protected_from_accidental_deletion
    }
    if ((Has 'description') -and $current.description -cne $s.description) {
        $changes.description = @{old=$current.description; new=$s.description}
        if ($s.description) { $params.Description = $s.description }
        elseif ($ou) { $params.Clear = 'description' }
    }
    if ($apply -and $params.Count) {
        if ($ou) { $null = Set-ADOrganizationalUnit @conn -Identity $ou.ObjectGUID @params }
        else { $null = New-ADOrganizationalUnit @conn -Name $s.name -Path $s.path @params }
    }
}
if ($restored) { $current = $null }
@{current=$current; changes=$changes}