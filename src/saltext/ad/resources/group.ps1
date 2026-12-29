Import-Module ActiveDirectory
$conn = @{}
if (Has 'domain_controller') { $conn.Server = $s.domain_controller }
if (Has 'credential') { $conn.Credential = Credential $s.credential }
$current = $null
$changes = @{}

function Escape-Ldap([string]$value) {
    $value.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29').Replace("`0",'\00')
}

function Get-DomainSuffix([string]$dn) {
    if ($dn -notmatch '(?:^|,)((?:DC=[a-z0-9-]+,)*DC=[a-z0-9-]+)$') { throw 'Expected a domain DN' }
    ($Matches[1] -replace 'DC=', '') -replace ',', '.'
}

function Get-QualifiedName([string]$sid) {
    $securityId = [System.Security.Principal.SecurityIdentifier]::new($sid)
    try { $securityId.Translate([System.Security.Principal.NTAccount]).Value }
    catch [System.Security.Principal.IdentityNotMappedException] { $securityId.Value }
}

$memberSids = @{}
$requestedLinks = @{}
function Resolve-Link([string]$value) {
    if ($requestedLinks.ContainsKey($value)) { return $requestedLinks[$value] }
    $lookup = $conn.Clone()
    if ($memberSids.ContainsKey($value)) { $sid = $memberSids[$value] }
    elseif ($attribute -eq 'SID') { $sid = $value }
    elseif ($attribute -eq 'SamAccountName') {
        if ($value.Contains('\')) {
            $nt = [System.Security.Principal.NTAccount]::new($value)
            $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
        } else {
            $match = '(sAMAccountName=' + (Escape-Ldap $value) + ')'
            $found = @(Get-ADObject @conn -LDAPFilter $match -Properties objectSid,sAMAccountName)
            if ($found.Count -ne 1 -or $found[0].SamAccountName -ne $value) { throw 'Unresolved account' }
            $sid = [string]$found[0].ObjectSID
        }
    } elseif ($attribute -eq 'ObjectGUID') {
        $found = @(Get-ADObject @conn -Identity ([guid]$value) -Properties objectSid)
        if ($found.Count -ne 1 -or $found[0].ObjectGUID -ne $value) { throw 'Unresolved GUID' }
        $sid = [string]$found[0].ObjectSID
    } elseif ($attribute -eq 'DistinguishedName') {
        if ($value -match '^CN=(S-1-[0-9-]+),CN=ForeignSecurityPrincipals,(DC=.+)$') {
            $sid = $Matches[1]
            $base = $group.DistinguishedName
            if (!$base) { $base = (Get-ADRootDSE @conn).defaultNamingContext }
            if ((Get-DomainSuffix $value) -ne (Get-DomainSuffix $base)) { throw 'Wrong foreign principal container' }
            return '<SID=' + [System.Security.Principal.SecurityIdentifier]::new($sid).Value + '>'
        }
        $domain = Get-DomainSuffix $value
        $base = $group.DistinguishedName
        if (!$base) { $base = (Get-ADRootDSE @conn).defaultNamingContext }
        if ($domain -ne (Get-DomainSuffix $base)) {
            # Never forward credentials to a server chosen by an arbitrary DN.
            if ($domain -notin (Get-ADForest @conn).Domains) { throw 'Outside selected forest' }
            $lookup.Server = $domain
        }
        $found = @(Get-ADObject @lookup -Identity $value -Properties objectSid)
        if ($found.Count -ne 1 -or $found[0].DistinguishedName -ne $value) { throw 'Unresolved DN' }
        $sid = [string]$found[0].ObjectSID
    } else { throw 'Unsupported member' }
    '<SID=' + [System.Security.Principal.SecurityIdentifier]::new($sid).Value + '>'
}

$attributes = @{
    description='description'; display_name='displayName'; managed_by='managedBy'
    notes='info'; admin_description='adminDescription'
}
$filter = '(sAMAccountName=' + (Escape-Ldap $s.group_name) + ')'
function Read-Target {
    Get-ADGroup @conn -LDAPFilter $filter -Properties (@('Members') + @($attributes.Values))
}
$rows = @(Read-Target)
$group = $rows[0]
$attribute = 'SamAccountName'
if (Has 'membership_attribute') { $attribute = $s.membership_attribute }
# Check aliases before filtering out absent exclusions or restoring a deleted group.
if ($ensure -eq 'present' -and $s.members_to_include -and $s.members_to_exclude) {
    $names = @($s.members_to_include) + @($s.members_to_exclude)
    if (($attribute -eq 'SamAccountName' -and ($names -like '*\*')) -or
        ($attribute -eq 'DistinguishedName' -and ($names -like 'CN=S-*,CN=ForeignSecurityPrincipals,*'))) {
        $seenLinks = @{}
        foreach ($name in $names) {
            $link = Resolve-Link $name
            if ($seenLinks.ContainsKey($link)) { throw 'Duplicate or conflicting membership' }
            $seenLinks[$link] = $true
            $requestedLinks[$name] = $link
        }
    }
}
$restored = $false
if (!$rows.Count -and $ensure -eq 'present' -and $s.restore_from_recycle_bin) {
    $deletedFilter = '(&(isDeleted=TRUE)(!(isRecycled=TRUE))' + `
        '(objectClass=group)' + $filter + ')'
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
if ($rows.Count -gt 1) { throw 'Ambiguous group' }
$group = $rows[0]
if ($group) {
    $id = $group.ObjectGUID
    $dn = $group.DistinguishedName
    $parent = $dn -replace '^(?:\\.|[^,\\])+,', ''
    if (!$group.Name -or !$parent -or $group.GroupScope -notin 'Global','Universal','DomainLocal' -or
        $group.GroupCategory -notin 'Security','Distribution') { throw 'Incomplete group metadata' }
    if (!$id -or $dn -eq $parent -or $group.SamAccountName -ne $s.group_name) { throw 'Incomplete group' }
    $current = @{
        group_name=$group.SamAccountName; common_name=$group.Name
        distinguished_name=$dn; path=$parent; group_scope=[string]$group.GroupScope
        category=[string]$group.GroupCategory
    }
    foreach ($key in $attributes.Keys) { $current[$key] = [string]$group.($attributes[$key]) }
}
$members = @()
$manage = (Has 'members') -or (Has 'members_to_include') -or (Has 'members_to_exclude')
if ($group -and ($ensure -eq 'get' -or $manage)) {
    $direct = @($group.Members | Where-Object { $_ })
    if ($attribute -eq 'DistinguishedName') {
        $members = $direct
    } else {
        try { $principals = @(Get-ADGroupMember @conn -Identity $id) }
        catch {
            if ($_.FullyQualifiedErrorId -ne 'ActiveDirectoryServer:0,Microsoft.ActiveDirectory.Management.Commands.GetADGroupMember') { throw }
            $principals = @(foreach ($link in $direct) {
                $resolved = @(Get-ADObject @conn -Identity $link -Properties sAMAccountName,objectSid)
                if ($resolved.Count -ne 1 -or $resolved[0].DistinguishedName -ne $link) { throw 'Unresolved direct member' }
                $resolved[0]
            })
        }
        $directLinks = @{}
        foreach ($link in $direct) { $directLinks[$link] = $true }
        $members = @(foreach ($member in $principals) {
            $sid = [string]$member.SID
            if (!$sid) { $sid = [string]$member.objectSid }
            if ($member.DistinguishedName -and !$directLinks.ContainsKey($member.DistinguishedName) -and
                (!$sid -or !$directLinks.ContainsKey("CN=$sid,CN=ForeignSecurityPrincipals," +
                    (($dn -split '(?<!\\),(?=DC=)',2)[1])))) { throw 'Inconsistent direct member' }
            $label = [string]$member.$attribute
            if ($attribute -eq 'SID') { $label = $sid }
            if ($attribute -eq 'SamAccountName' -and ($member.ObjectClass -eq 'foreignSecurityPrincipal' -or
                ($member.DistinguishedName -and (Get-DomainSuffix $member.DistinguishedName) -ne (Get-DomainSuffix $dn)))) {
                $label = Get-QualifiedName $sid
            }
            if (!$label) { throw 'Unresolved group member' }
            if ($sid) { $memberSids[$label] = $sid }
            $label
        })
        if ($members.Count -ne $direct.Count) { throw 'Incomplete group membership' }
    }
    $members = @($members | Sort-Object -Unique)
    if ($members.Count -ne $direct.Count) { throw 'Ambiguous group membership' }
    $current.membership_attribute = $attribute
    $current.members = $members
}
if ($ensure -eq 'absent' -and $group) {
    $changes.ensure = @{old='present'; new='absent'}
    if ($apply) { $null = Remove-ADGroup @conn -Identity $id -Confirm:$false }
} elseif ($ensure -eq 'present') {
    $params = @{}
    $replace = @{}
    $clear = @()
    if (!$group) {
        $changes.ensure = @{old='absent'; new='present'}
        $params = @{Name=$s.group_name; SamAccountName=$s.group_name; GroupScope='Global'; GroupCategory='Security'}
        if (Has 'common_name') { $params.Name = $s.common_name }
        if (Has 'path') { $params.Path = $s.path }
    }
    foreach ($key in (@('common_name','group_scope','category','path') + @($attributes.Keys))) {
        if (!(Has $key)) { continue }
        $old = $current.$key
        if ($old -ceq $s.$key) { continue }
        if ($key -in 'path','managed_by','common_name' -and $old -eq $s.$key) { continue }
        $changes[$key] = @{old=$old; new=$s.$key}
        if ($key -eq 'group_scope') { $params.GroupScope = $s.group_scope }
        elseif ($key -eq 'category') { $params.GroupCategory = $s.category }
        elseif ($attributes.ContainsKey($key)) {
            if ($s.$key) { $replace[$attributes[$key]] = $s.$key }
            elseif ($group) { $clear += $attributes[$key] }
        }
    }
    $add = @()
    $remove = @()
    if ($manage -and $attribute -eq 'SamAccountName') {
        # Match qualified aliases against the actual links, not bare SAM strings.
        $requested = @{}
        foreach ($field in 'members','members_to_include','members_to_exclude') {
            if (!(Has $field)) { continue }
            $normalized = @(foreach ($name in $s.$field) {
                $label = $name
                if ($name.Contains('\') -and !$memberSids.ContainsKey($name)) {
                    $link = Resolve-Link $name
                    $sid = $link.Substring(5, $link.Length - 6)
                    $match = @($members | Where-Object { $memberSids[$_] -eq $sid })
                    if ($match.Count -gt 1) { throw 'Ambiguous principal' }
                    if ($match.Count) { $label = $match[0] }
                    else { $memberSids[$name] = $sid }
                }
                if ($requested.ContainsKey($label)) { throw 'Duplicate or conflicting membership' }
                $requested[$label] = $true
                $label
            })
            $s.$field = $normalized
        }
    }
    if ($manage) {
        if (Has 'members') {
            $desired = @($s.members)
        } else {
            $desired = @($members | Where-Object { $_ -notin $s.members_to_exclude })
            if (Has 'members_to_include') { $desired += $s.members_to_include }
        }
        $desired = @($desired | Sort-Object -Unique)
        $add = @($desired | Where-Object { $_ -notin $members })
        $remove = @($members | Where-Object { $_ -notin $desired })
        if ($add.Count -or $remove.Count) { $changes.members = @{old=$members; new=$desired} }
    }
    if ($add.Count -or $remove.Count) {
        $add = @(foreach ($value in $add) { Resolve-Link $value })
        $remove = @(foreach ($value in $remove) { Resolve-Link $value })
        $links = @($add + $remove | Sort-Object -Unique)
        if ($links.Count -ne $add.Count + $remove.Count) { throw 'Conflicting member aliases' }
    }
    if ($apply -and $changes.Count) {
        if (!$group) {
            if ($replace.Count) { $params.OtherAttributes = $replace }
            $created = New-ADGroup @conn @params -PassThru
            $id = $created.ObjectGUID
        } else {
            if ($clear.Count) { $params.Clear = [string[]]$clear }
            if ($replace.Count) { $params.Replace = $replace }
            if ($changes.group_scope -and $s.group_scope -ne 'Universal' -and $current.group_scope -ne 'Universal') {
                $null = Set-ADGroup @conn -Identity $id -GroupScope Universal
            }
            if ($params.Count) { $null = Set-ADGroup @conn -Identity $id @params }
            if ($changes.common_name) { $null = Rename-ADObject @conn -Identity $id -NewName $s.common_name }
            if ($changes.path) { $null = Move-ADObject @conn -Identity $id -TargetPath $s.path }
        }
        if (!$id) { throw 'Missing group identity' }
        if ($add.Count) { $null = Set-ADGroup @conn -Identity $id -Add @{member=[string[]]$add} }
        if ($remove.Count) { $null = Set-ADGroup @conn -Identity $id -Remove @{member=[string[]]$remove} }
    }
}
if ($restored) { $current = $null }
@{current=$current; changes=$changes}
