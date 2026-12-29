Import-Module ActiveDirectory
Import-Module Kds
if ((Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -ne 2) {
    # Resolve role SIDs in the target forest rather than trusting localized names.
    $domain = Get-ADDomain
    if (!$domain.DomainSID -or !$domain.Forest) { throw 'Unknown domain' }
    $root = Get-ADDomain -Identity $domain.Forest
    if (!$root.DomainSID) { throw 'Unknown root domain' }
    $admins = [Security.Principal.SecurityIdentifier]::new("$($domain.DomainSID)-512")
    $enterprise = [Security.Principal.SecurityIdentifier]::new("$($root.DomainSID)-519")
    $token = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList $token
        if (!$principal.IsInRole($admins) -and !$principal.IsInRole($enterprise)) {
            throw 'KDS requires a DC or domain/enterprise admin role'
        }
    } finally { $token.Dispose() }
}
$format = "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'"
if ($s.time_format -in 'local','dsc') {
    $local = [datetime]::Parse($s.effective_time, [cultureinfo]::CurrentCulture)
    if ([TimeZoneInfo]::Local.IsInvalidTime($local) -or [TimeZoneInfo]::Local.IsAmbiguousTime($local)) {
        throw 'Invalid or ambiguous local time'
    }
    $effective = $local.ToUniversalTime()
} else {
    $effective = [datetime]::ParseExact($s.effective_time, $format, [cultureinfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal')
}
$null = $effective.ToFileTimeUtc()
$ids = @{}
$keys = @(Get-KdsRootKey -ErrorAction Stop)
# On an empty Server 2022 forest Kds emits one explicit null. Verify via AD.
if ($keys.Count -eq 1 -and $null -eq $keys[0]) {
    $base = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
    if (!$base -or @(Get-ADObject -SearchBase $base -LDAPFilter '(objectClass=msKds-ProvRootKey)' -ErrorAction Stop).Count) {
        throw 'Inconsistent KDS inventory'
    }
    $keys = @()
}
$selected = @(foreach ($key in $keys) {
    if (!$key.KeyId -or !$key.EffectiveTime) { throw 'Incomplete KDS inventory' }
    $keyId = [guid]$key.KeyId
    if ($keyId -eq [guid]::Empty -or $ids.ContainsKey($keyId)) { throw 'Invalid KDS key inventory' }
    $ids[$keyId] = $key.EffectiveTime.ToUniversalTime()
    if ($key.EffectiveTime.ToUniversalTime() -eq $effective) { $key }
})
if ($selected.Count -gt 1) { throw 'Ambiguous effective time' }
$current = $null
$changes = @{}
if ($selected.Count) {
    $key = $selected[0]
    $id = ([guid]$key.KeyId).ToString()
    $config = (Get-ADRootDSE).configurationNamingContext
    if (!$config) { throw 'Missing configuration naming context' }
    $dn = "CN=$id,CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,$config"
    $current = @{
        effective_time = $effective.ToString($format, [cultureinfo]::InvariantCulture)
        key_id = $id
        creation_time = $key.CreationTime.ToUniversalTime().ToString('o')
        distinguished_name = $dn
    }
    if ($ensure -eq 'absent') {
        if ($keys.Count -eq 1 -and !$s.force_remove) { throw 'Refusing to delete the last KDS key' }
        $changes.ensure = @{old = 'present'; new = 'absent'}
        if ($apply) {
            # Refuse a stale selection or count immediately before deleting.
            $latest = @(Get-KdsRootKey)
            if ($latest.Count -ne $ids.Count) { throw 'KDS inventory changed' }
            foreach ($item in $latest) {
                $guid = [guid]$item.KeyId
                if (!$ids.ContainsKey($guid) -or $ids[$guid] -ne $item.EffectiveTime.ToUniversalTime()) {
                    throw 'KDS inventory changed'
                }
                $ids.Remove($guid)
            }
            $null = Remove-ADObject -Identity $dn -Confirm:$false
        }
    }
} elseif ($ensure -eq 'present') {
    if ($effective -le [datetime]::UtcNow -and !$s.allow_unsafe_effective_time) {
        throw 'Refusing to backdate a KDS key'
    }
    $changes.ensure = @{old = 'absent'; new = 'present'}
    if ($apply) { $null = Add-KdsRootKey -EffectiveTime $effective }
}
@{current = $current; changes = $changes}
