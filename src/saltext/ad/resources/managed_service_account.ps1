Import-Module ActiveDirectory -ErrorAction Stop
$connection = @{}
if (Has 'credential') { $connection.Credential = Credential $s.credential }
if (Has 'domain_controller') { $connection.Server = $s.domain_controller }
$sam = $s.service_account_name + '$'
# Use an exact LDAP match; do not reinterpret SID- or GUID-shaped SAM names.
$escaped = $sam.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
$attributes = @{
    description = 'description'
    display_name = 'displayName'
}
$flags = @{
    enabled = 'Enabled'
    trusted_for_delegation = 'TrustedForDelegation'
}
$properties = [string[]]@($attributes.Values) + @('TrustedForDelegation', 'KerberosEncryptionType', 'PrincipalsAllowedToRetrieveManagedPassword')
$rows = @(Get-ADServiceAccount @connection -LDAPFilter "(sAMAccountName=$escaped)" -Properties $properties)
if ($rows.Count -gt 1) { throw 'Ambiguous account' }
$current = $null
$changes = @{}
$memberKey = 'SamAccountName'
if (Has 'membership_attribute') { $memberKey = $s.membership_attribute }
function Resolve-PrincipalDN($member) {
    if ($memberKey -in @('DistinguishedName','ObjectGUID')) {
        $matchesFound = @(Get-ADObject @connection -Identity $member -Properties 'objectSid')
    } else {
        $escapedMember = $member.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
        $requested = @('objectSid')
        if ($memberKey -eq 'SamAccountName') { $requested += 'sAMAccountName' }
        $matchesFound = @(Get-ADObject @connection -LDAPFilter "($memberKey=$escapedMember)" -Properties $requested)
    }
    $principal = $matchesFound[0]
    if ($matchesFound.Count -ne 1 -or !$principal.ObjectSid -or !$principal.DistinguishedName -or
        [string]$principal.$memberKey -ne $member) { throw 'Unresolved service principal' }
    [string]$principal.DistinguishedName
}
if ($rows.Count) {
    $row = $rows[0]
    $id = $row.ObjectGUID
    if (!$id -or $row.SamAccountName -ne $sam -or $row.ObjectClass -notin @('msDS-ManagedServiceAccount','msDS-GroupManagedServiceAccount')) {
        throw 'Unexpected account identity'
    }
    $dn = [string]$row.DistinguishedName
    if ($dn -notmatch '^(?:\\.|[^,\\])+, *(.+)$') { throw 'Missing account parent' }
    $current = @{
        service_account_name = $s.service_account_name
        distinguished_name = $dn
        path = $Matches[1]
        common_name = $row.Name
        object_guid = [string]$id
    }
    foreach ($key in $attributes.Keys) {
        $property = $attributes[$key]
        $value = $row.$property
        $current[$key] = [string]$value
    }
    $current.account_type = 'Group'
    if ($row.ObjectClass -eq 'msDS-ManagedServiceAccount') { $current.account_type = 'Standalone' }
    foreach ($key in $flags.Keys) {
        $property = $flags[$key]
        $current[$key] = $row.$property
    }
    $current.kerberos_encryption_type = @([string]$row.KerberosEncryptionType -split ',\s*' | Where-Object { $_ })
    $current.membership_attribute = $memberKey
    $current.managed_password_principals = @(
        foreach ($member in $row.PrincipalsAllowedToRetrieveManagedPassword) {
            if ($memberKey -eq 'DistinguishedName') { [string]$member; continue }
            try { $resolved = @(Get-ADObject @connection -Identity $member -Properties $memberKey) }
            catch {
                if ($_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') { throw }
                # Preserve dangling references for inspection, not silent removal.
                if (Has 'managed_password_principals') { throw 'Unresolved existing principal' }
                [string]$member
                continue
            }
            if ($resolved.Count -ne 1 -or !$resolved[0].$memberKey) { throw 'Unresolved service principal' }
            [string]$resolved[0].$memberKey
        }
    )
}
$before = $current
if ($ensure -eq 'absent' -and $current) {
    $changes.ensure = @{old='present'; new='absent'}
    if ($apply) { $null = Remove-ADServiceAccount @connection -Identity $id -Confirm:$false }
}
if ($ensure -eq 'present') {
    $recreate = $current -and $s.account_type -ne $current.account_type
    if ($recreate) {
        if (!$s.recreate_from_guid -or $s.recreate_from_guid -ne [string]$id) {
            throw 'Account type change requires confirmed object GUID'
        }
        $changes.account_type = @{old=$current.account_type;new=$s.account_type}
        $changes.object_guid = @{old=[string]$id;new='replace'}
        $current = $null
    }
    $params = @{}
    $replace = @{}
    $clear = @()
    if (!$current) {
        if (!$recreate) { $changes.ensure = @{old='absent'; new='present'} }
        $params.Name = $s.service_account_name
        $params.SamAccountName = $sam
        if (Has 'path') { $params.Path = $s.path }
        if ($s.account_type -eq 'Standalone') { $params.RestrictToSingleComputer = $true }
        else {
            $domain = (Get-ADDomain @connection).DNSRoot
            if (!$domain) { throw 'Unknown account domain' }
            $params.DNSHostName = $s.service_account_name + '.' + $domain
        }
    } elseif ((Has 'path') -and $s.path -ne $current.path) {
        $changes.path = @{old=$current.path; new=$s.path}
    }
    if (Has 'common_name') {
        if (!$current) { $params.Name = $s.common_name }
        elseif ($current.common_name -cne $s.common_name) {
            $changes.common_name = @{old=$current.common_name; new=$s.common_name}
        }
    }
    foreach ($key in $attributes.Keys) {
        if (!(Has $key)) { continue }
        $property = $attributes[$key]
        $wanted = $s.$key
        $old = $null
        if ($current) { $old = $current[$key] }
        if ($current -and $old -ceq $wanted) { continue }
        if ($wanted.Length) { $replace[$property] = $wanted }
        elseif ($current) { $clear += $property }
        if ($current) { $changes[$key] = @{old=$old; new=$wanted} }
    }
    foreach ($key in $flags.Keys) {
        if (!(Has $key)) { continue }
        if ($current) {
            if ($null -eq $current[$key]) { throw 'Unreadable account flag' }
            if ($current[$key] -eq $s.$key) { continue }
            $changes[$key] = @{old=$current[$key]; new=$s.$key}
        }
        $params[$flags[$key]] = $s.$key
    }
    foreach ($key in 'kerberos_encryption_type','managed_password_principals') {
        if (!(Has $key)) { continue }
        $wanted = [string[]]$s.$key
        if ($current) {
            $old = $current[$key]
            if ($old.Count -eq $wanted.Count -and !(Compare-Object $old $wanted)) { continue }
            $changes[$key] = @{old=$old; new=$wanted}
        }
        if ($key -eq 'kerberos_encryption_type') {
            $params.KerberosEncryptionType = $wanted
        } elseif ($wanted.Count) {
            $members = [string[]]@(foreach ($member in $wanted) { Resolve-PrincipalDN $member })
            if ($recreate -and $before.distinguished_name -in $members) { throw 'Cannot grant to replaced identity' }
            $params.PrincipalsAllowedToRetrieveManagedPassword = $members
        } elseif ($current) {
            $params.PrincipalsAllowedToRetrieveManagedPassword = $null
        }
    }
    if ($apply -and $changes.Count) {
        if (!$current) {
            if ($replace.Count) { $params.OtherAttributes = $replace }
            if ($recreate) { $null = Remove-ADServiceAccount @connection -Identity $id -Confirm:$false }
            $null = New-ADServiceAccount @connection @params
        } else {
            if ($replace.Count) { $params.Replace = $replace }
            if ($clear.Count) { $params.Clear = [string[]]$clear }
            if ($params.Count) { $null = Set-ADServiceAccount @connection @params -Identity $id }
            if ($changes.path) { $null = Move-ADObject @connection -Identity $id -TargetPath $s.path }
            if ($changes.common_name) { $null = Rename-ADObject @connection -Identity $id -NewName $s.common_name }
        }
    }
}
@{current=$before; changes=$changes}
