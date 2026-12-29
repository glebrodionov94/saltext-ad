Import-Module ActiveDirectory -ErrorAction Stop
$connection = @{}
if (Has 'credential') { $connection.Credential = Credential $s.credential }
if (Has 'domain_controller') { $connection.Server = $s.domain_controller }
if (!$connection.Server) { $connection.Server = $s.domain_name }
elseif ((Get-ADDomain @connection).DNSRoot -ne $s.domain_name) { throw 'Wrong account domain' }
$sam = $s.user_name
# Use an exact LDAP match; do not reinterpret SID- or GUID-shaped SAM names.
$escaped = $sam.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
$attributes = @{
    user_principal_name = 'UserPrincipalName'
    display_name = 'DisplayName'
    given_name = 'GivenName'
    initials = 'Initials'
    surname = 'sn'
    description = 'Description'
    street_address = 'StreetAddress'
    po_box = 'PostOfficeBox'
    city = 'l'
    state = 'st'
    postal_code = 'PostalCode'
    country = 'c'
    department = 'Department'
    division = 'Division'
    company = 'Company'
    office = 'physicalDeliveryOfficeName'
    job_title = 'title'
    email_address = 'mail'
    employee_id = 'EmployeeID'
    employee_number = 'EmployeeNumber'
    home_directory = 'HomeDirectory'
    home_drive = 'HomeDrive'
    home_page = 'wWWHomePage'
    profile_path = 'ProfilePath'
    logon_script = 'scriptPath'
    notes = 'info'
    office_phone = 'telephoneNumber'
    mobile_phone = 'mobile'
    fax = 'facsimileTelephoneNumber'
    pager = 'Pager'
    ip_phone = 'IPPhone'
    home_phone = 'HomePhone'
    manager = 'Manager'
    logon_workstations = 'userWorkStations'
    organization = 'o'
    other_name = 'middleName'
    service_principal_names = 'ServicePrincipalName'
    proxy_addresses = 'ProxyAddresses'
    admin_description = 'adminDescription'
    phonetic_display_name = 'msDS-PhoneticDisplayName'
    preferred_language = 'preferredLanguage'
    simple_display_name = 'displayNamePrintable'
}
$flags = @{
    enabled = 'Enabled'
    password_never_expires = 'PasswordNeverExpires'
    cannot_change_password = 'CannotChangePassword'
    change_password_at_logon = 'ChangePasswordAtLogon'
    trusted_for_delegation = 'TrustedForDelegation'
    account_not_delegated = 'AccountNotDelegated'
    allow_reversible_password_encryption = 'AllowReversiblePasswordEncryption'
    compound_identity_supported = 'CompoundIdentitySupported'
    password_not_required = 'PasswordNotRequired'
    smartcard_logon_required = 'SmartcardLogonRequired'
}
function ReadPhoto([string]$value) {
    if ($value -notmatch '^[a-z]:[\\/]') {
        return ,([Convert]::FromBase64String($value))
    }
    $file = [IO.FileInfo]::new($value)
    if ([IO.DriveInfo]::new($file.Directory.Root.Name).DriveType -ne 'Fixed') { throw 'Expected a local disk' }
    $dir = $file.Directory
    while ($dir) {
        if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link' }
        $dir = $dir.Parent
    }
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link' }
    $stream = $file.OpenRead()
    try {
        if ($stream.Length -lt 3 -or $stream.Length -gt 102400) { throw 'Invalid photo size' }
        $bytes = [IO.BinaryReader]::new($stream).ReadBytes([int]$stream.Length)
        if ($bytes[0] -ne 255 -or $bytes[1] -ne 216 -or $bytes[2] -ne 255) { throw 'Expected JPEG' }
        return ,$bytes
    } finally { $stream.Dispose() }
}
function PhotoDigest([byte[]]$bytes, [switch]$Legacy) {
    if (!$bytes.Length) { return '' }
    if ($Legacy) { $hash = [Security.Cryptography.MD5]::Create() }
    else { $hash = [Security.Cryptography.SHA256]::Create() }
    try { return [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '') }
    finally { $hash.Dispose() }
}
$properties = [string[]]@($attributes.Values) + @('PasswordNeverExpires', 'CannotChangePassword', 'TrustedForDelegation', 'AccountNotDelegated', 'AllowReversiblePasswordEncryption', 'CompoundIdentitySupported', 'PasswordNotRequired', 'SmartcardLogonRequired', 'pwdLastSet', 'thumbnailPhoto', 'cn')
if ($ensure -eq 'present' -and (Has 'thumbnail_photo')) {
    $bytes = ReadPhoto $s.thumbnail_photo
    $digest = PhotoDigest $bytes
}
# Only attributes explicitly requested by the caller are read. Python checks the minion allowlist.
$ldap = @{}
foreach ($mode in 'attributes','attributes_to_include','attributes_to_exclude','attributes_to_clear','attribute_names') {
    if (!(Has $mode)) { continue }
    $names = $s.$mode
    if ($mode -notin 'attributes_to_clear','attribute_names') { $names = $s.$mode.PSObject.Properties.Name }
    foreach ($n in $names) {
        if ($n -cnotmatch '^[A-Za-z][A-Za-z0-9-]{0,62}$' -or $n -in $attributes.Values -or $n -in $properties) { throw 'Reserved LDAP field' }
        if (!$ldap.ContainsKey($n)) { $ldap[$n] = @{} }
        $ldap[$n][$mode] = $s.$mode.$n
    }
}
if ($ldap.Count) {
    $schema = (Get-ADRootDSE @connection).schemaNamingContext
    if (!$schema) { throw 'Schema unavailable' }
    $properties += 'allowedAttributes','allowedAttributesEffective'
    foreach ($n in $ldap.Keys) {
        $defs = @(Get-ADObject @connection -SearchBase $schema -LDAPFilter "(&(objectClass=attributeSchema)(lDAPDisplayName=$n))" `
            -Properties lDAPDisplayName,attributeSyntax,isSingleValued,systemOnly,systemFlags,searchFlags,isDefunct,linkID,rangeLower,rangeUpper)
        $def = $defs[0]
        if ($defs.Count -ne 1 -or $def.lDAPDisplayName -ne $n -or $def.isSingleValued -isnot [bool] -or
            $def.attributeSyntax -ne '2.5.5.12' -or $def.systemOnly -or $def.isDefunct -or $def.linkID -or
            ([int]$def.systemFlags -band 4) -or ([int]$def.searchFlags -band 128)) { throw 'Unsupported LDAP schema' }
        $op = $ldap[$n]
        $op.single = $def.isSingleValued
        $op.name = [string]$def.lDAPDisplayName
        if ($op.single -and ($op.attributes_to_include -or $op.attributes_to_exclude -or $op.attributes -is [array])) { throw 'Single-valued LDAP attribute' }
        foreach ($mode in 'attributes','attributes_to_include','attributes_to_exclude') {
            foreach ($v in $op[$mode]) {
                if ($v.Length -lt $def.rangeLower -or ($def.rangeUpper -and $v.Length -gt $def.rangeUpper)) { throw 'LDAP value outside schema range' }
            }
        }
        $properties += $op.name
    }
}
function ReadUser {
    Get-ADUser @connection -LDAPFilter "(sAMAccountName=$escaped)" -Properties $properties
}
$rows = @(ReadUser)
if ($ldap.Count -and !$rows.Count -and $ensure -eq 'present') {
    # Walk user, its parents and auxiliary classes before attempting New-ADUser.
    $pending = [Collections.Generic.Queue[string]]::new()
    $pending.Enqueue('user')
    $seenClasses = @{}
    $onUser = @{}
    while ($pending.Count) {
        $className = $pending.Dequeue()
        if ($seenClasses.ContainsKey($className)) { continue }
        if ($className -notmatch '^[a-z][a-z0-9-]*$') { throw 'Invalid class' }
        $seenClasses[$className] = $true
        $classes = @(Get-ADObject @connection -SearchBase $schema -LDAPFilter "(&(objectClass=classSchema)(lDAPDisplayName=$className))" `
            -Properties subClassOf,auxiliaryClass,systemAuxiliaryClass,mayContain,systemMayContain)
        if ($classes.Count -ne 1) { throw 'Missing class' }
        $cls = $classes[0]
        foreach ($field in 'mayContain','systemMayContain') { foreach ($attr in $cls.$field) { $onUser[$attr]=$true } }
        foreach ($field in 'subClassOf','auxiliaryClass','systemAuxiliaryClass') { foreach ($parent in $cls.$field) { $pending.Enqueue($parent) } }
    }
    foreach ($n in $ldap.Keys) { if (!$onUser.ContainsKey($n)) { throw 'Attribute not allowed on users' } }
}
$rotate = $ensure -eq 'present' -and (Has 'password_never_resets') -and !$s.password_never_resets
if ($rotate -and (!$rows.Count -or !$s.domain_controller -or !$s.password -or !$s.expected_object_guid -or
    [long]$s.expected_pwd_last_set -le 0)) { throw 'Expected existing account and reset guards' }
$restorePlan = $null
if (!$rows.Count -and $ensure -eq 'present' -and $s.restore_from_recycle_bin) {
    # Match the SAM, not just the old RDN: CN may differ or belong to someone else.
    $filter = "(&(isDeleted=TRUE)(!(isRecycled=TRUE))(objectClass=user)(!(objectClass=computer))(sAMAccountName=$escaped))"
    $deleted = @(Get-ADObject @connection -LDAPFilter $filter -IncludeDeletedObjects `
        -Properties whenChanged,sAMAccountName,isDeleted,isRecycled | Sort-Object whenChanged -Descending)
    if ($deleted.Count) {
        $candidate = $deleted[0]
        if (!$candidate.ObjectGUID -or $candidate.ObjectClass -ne 'user' -or
            $candidate.SamAccountName -ne $sam -or !$candidate.isDeleted -or $candidate.isRecycled -or
            ($deleted.Count -gt 1 -and (!$candidate.whenChanged -or $candidate.whenChanged -eq $deleted[1].whenChanged))) {
            throw 'Unexpected or ambiguous deleted account'
        }
        $restorePlan = @{current=$null; changes=@{
            ensure=@{old='absent'; new='present'}
            restore_from_recycle_bin=@{old=$null; new=[string]$candidate.ObjectGUID}
        }}
        if (!$apply) { return $restorePlan }
        $restore = @{Identity=$candidate.ObjectGUID; Confirm=$false}
        if (Has 'path') { $restore.TargetPath = $s.path }
        if (Has 'common_name') { $restore.NewName = $s.common_name }
        $null = Restore-ADObject @connection @restore
        $rows = @(ReadUser)
        if ($rows.Count -ne 1 -or $rows[0].ObjectGUID -ne $candidate.ObjectGUID) {
            throw 'Restored account not confirmed'
        }
    }
}
if ($rows.Count -gt 1) { throw 'Ambiguous account' }
$current = $null
$changes = @{}
if ($rows.Count) {
    $row = $rows[0]
    $id = $row.ObjectGUID
    if (!$id -or $row.SamAccountName -ne $sam -or $row.ObjectClass -notin @('user')) {
        throw 'Unexpected account identity'
    }
    $dn = [string]$row.DistinguishedName
    if ($dn -notmatch '^(?:\\.|[^,\\])+, *(.+)$') { throw 'Missing account parent' }
    $current = @{
        user_name = $s.user_name
        distinguished_name = $dn
        object_guid = [string]$id
        pwd_last_set = [string]$row.pwdLastSet
        path = $Matches[1]
        common_name = $row.Name
        domain_name = $s.domain_name
    }
    if ($ldap.Count) {
        $current.attributes = @{}
        foreach ($op in $ldap.Values) {
            $n = $op.name
            if ($n -notin $row.allowedAttributes) { throw 'Attribute not available on object' }
            $values = [string[]]@(foreach ($v in $row.$n) { if ($null -ne $v) { [string]$v } })
            if ($op.single) { $current.attributes[$n] = $values[0] }
            else { $current.attributes[$n] = $values }
        }
    }
    if ($row.cn) { $current.common_name = [string]$row.cn }
    $current.domain_controller = $s.domain_controller
    if ($ensure -eq 'get') {
        $current.thumbnail_photo = $null
        $current.thumbnail_photo_md5 = $null
        if ($row.thumbnailPhoto.Length) {
            $current.thumbnail_photo = [Convert]::ToBase64String($row.thumbnailPhoto)
            $current.thumbnail_photo_md5 = PhotoDigest $row.thumbnailPhoto -Legacy
        }
    }
    foreach ($key in $attributes.Keys) {
        $property = $attributes[$key]
        $value = $row.$property
        if ($key -in @('service_principal_names','proxy_addresses')) {
            $current[$key] = [string[]]@($value | Where-Object { $_ })
            continue
        }
        $current[$key] = [string]$value
    }
    foreach ($key in $flags.Keys) {
        $property = $flags[$key]
        $current[$key] = $row.$property
    }
    if ($null -ne $row.pwdLastSet) { $current.change_password_at_logon = $row.pwdLastSet -eq 0 }
    $current.thumbnail_photo_hash = PhotoDigest $row.thumbnailPhoto
}
if ($rotate) {
    # A newer version consumes this request, not proof of password equality.
    if ($current.object_guid -ne $s.expected_object_guid -or
        [long]$current.pwd_last_set -lt [long]$s.expected_pwd_last_set) { throw 'Password reset guard mismatch' }
    if ($current.pwd_last_set -ceq $s.expected_pwd_last_set) {
        $changes.password_reset = @{old=$false; new=$true}
        if ($apply) {
            if ($s.password_authentication -eq 'Negotiate') { $connection.AuthType = 'Negotiate' }
            $null = Set-ADAccountPassword @connection -Identity $id -Reset -NewPassword (Secure $s.password) -Confirm:$false
        }
    }
    return @{current=$current; changes=$changes}
}
if ($ensure -eq 'absent' -and $current) {
    $changes.ensure = @{old='present'; new='absent'}
    if ($apply) { $null = Remove-ADUser @connection -Identity $id -Confirm:$false }
}
if ($ensure -eq 'present') {
    $params = @{}
    $replace = @{}
    $clear = @()
    $addValues = @{}
    $removeValues = @{}
    foreach ($op in $ldap.Values) {
        $n = $op.name
        $old = $null
        if ($current) { $old = $current.attributes[$n] }
        $deltaKey = "attributes.$n"
        if ($op.single) {
            $wanted = $op.attributes
            if ($old -ceq $wanted) { continue }
            if ($null -eq $wanted) { $clear += $n } else { $replace[$n] = $wanted }
        } else {
            if (!$current) { $old = [string[]]@() }
            if ($op.ContainsKey('attributes') -or $op.ContainsKey('attributes_to_clear')) {
                $wanted = [string[]]@()
                if ($op.ContainsKey('attributes')) { $wanted = [string[]]@($op.attributes) }
                if ($wanted.Count -eq $old.Count -and !(Compare-Object $old $wanted -CaseSensitive)) { continue }
                if ($wanted.Count) { $replace[$n] = $wanted } else { $clear += $n }
            } else {
                $add = [string[]]@(foreach ($v in $op.attributes_to_include) { if ($v -notin $old) { $v } })
                $remove = [string[]]@(foreach ($v in $old) { if ($v -in $op.attributes_to_exclude) { $v } })
                if (!$add.Count -and !$remove.Count) { continue }
                $wanted = [string[]]@(foreach ($v in $old) { if ($v -notin $remove) { $v } }) + $add
                if (!$current) { $replace[$n] = $add }
                else {
                    if ($add.Count) { $addValues[$n] = $add }
                    if ($remove.Count) { $removeValues[$n] = $remove }
                }
            }
        }
        if ($current -and $n -notin $row.allowedAttributesEffective) { throw 'LDAP attribute not writable' }
        $changes[$deltaKey] = @{old=$old; new=$wanted}
    }
    if (!$current) {
        $changes.ensure = @{old='absent'; new='present'}
        $params.Name = $s.user_name
        $params.SamAccountName = $sam
        if (Has 'path') { $params.Path = $s.path }
        if ((Has 'password') -and $s.password -isnot [string]) { throw 'Expected a password string' }
        if ($s.enabled -and !(Has 'password') -and !$s.password_not_required) {
            throw 'Enabling a new account requires an initial password'
        }
        if (Has 'password') { $params.AccountPassword = Secure $s.password }
        if (!(Has 'enabled')) { $params.Enabled = (Has 'password') }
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
        if ($key -in @('service_principal_names','proxy_addresses')) {
            $wanted = [string[]]$wanted
            if ($current -and $old.Count -eq $wanted.Count -and !(
                Compare-Object $old $wanted -CaseSensitive:($key -eq 'proxy_addresses')
            )) { continue }
            if ($wanted.Count) { $replace[$property] = $wanted }
            elseif ($current) { $clear += $property }
            if ($current) { $changes[$key] = @{old=$old; new=$wanted} }
            continue
        }
        if ($current -and $old -ceq $wanted) { continue }
        if ($wanted.Length) { $replace[$property] = $wanted }
        elseif ($current) { $clear += $property }
        if ($current) { $changes[$key] = @{old=$old; new=$wanted} }
    }
    foreach ($key in $flags.Keys) {
        if (!(Has $key)) { continue }
        if ($current -and $key -eq 'change_password_at_logon') { continue }
        if ($current) {
            if ($null -eq $current[$key]) { throw 'Unreadable account flag' }
            if ($current[$key] -eq $s.$key) { continue }
            $changes[$key] = @{old=$current[$key]; new=$s.$key}
        }
        $params[$flags[$key]] = $s.$key
    }
    if (Has 'thumbnail_photo') {
        if ($current -and $digest -ne $current.thumbnail_photo_hash) {
            $changes.thumbnail_photo_hash = @{old=$current.thumbnail_photo_hash; new=$digest}
            if (!$bytes.Length) { $clear += 'thumbnailPhoto' }
        }
        if ($bytes.Length -and (!$current -or $changes.thumbnail_photo_hash)) {
            $replace.thumbnailPhoto = $bytes
        }
    }
    if ($apply -and $changes.Count) {
        if (!$current) {
            if ($replace.Count) { $params.OtherAttributes = $replace }
            $null = New-ADUser @connection @params -WarningAction Stop
        } else {
            if ($addValues.Count) { $params.Add = $addValues }
            if ($removeValues.Count) { $params.Remove = $removeValues }
            if ($replace.Count) { $params.Replace = $replace }
            if ($clear.Count) { $params.Clear = [string[]]$clear }
            if ($params.Count) { $null = Set-ADUser @connection @params -Identity $id }
            if ($changes.path) { $null = Move-ADObject @connection -Identity $id -TargetPath $s.path }
            if ($changes.common_name) { $null = Rename-ADObject @connection -Identity $id -NewName $s.common_name }
        }
    }
}
if ($restorePlan) { return $restorePlan }
@{current=$current; changes=$changes}