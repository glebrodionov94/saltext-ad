Import-Module ActiveDirectory
function Resolve-TypeGuid([string]$name) {
    $guid = [guid]::Empty
    if ([guid]::TryParse($name, [ref]$guid)) { return $guid }
    $escaped = $name.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29').Replace("`0",'\00')
    $root = Get-ADRootDSE
    $items = @(Get-ADObject -SearchBase $root.schemaNamingContext -Properties schemaIDGUID `
        -LDAPFilter "(&(schemaIDGUID=*)(lDAPDisplayName=$escaped))")
    if ($items.Count -eq 0) {
        $items = @(Get-ADObject -SearchBase ("CN=Extended-Rights," + $root.configurationNamingContext) `
            -Properties rightsGUID -LDAPFilter "(&(objectClass=controlAccessRight)(displayName=$escaped))")
        if ($items.Count -eq 1 -and $items[0].rightsGUID) { return [guid]$items[0].rightsGUID }
    } elseif ($items.Count -eq 1 -and $items[0].schemaIDGUID) {
        return [guid]::new([byte[]]$items[0].schemaIDGUID)
    }
    throw 'Missing or ambiguous object type'
}
$type = Resolve-TypeGuid $s.object_type
$inherited = Resolve-TypeGuid $s.inherited_object_type
$sid = if ($s.identity_reference -match '^S-1-') {
    [System.Security.Principal.SecurityIdentifier]::new($s.identity_reference)
} else {
    [System.Security.Principal.NTAccount]::new($s.identity_reference).Translate([System.Security.Principal.SecurityIdentifier])
}
$path = 'AD:\' + $s.path
$drive = Get-PSDrive -Name AD -ErrorAction SilentlyContinue
if (!$drive) { $drive = New-PSDrive -Name AD -PSProvider ActiveDirectory -Root '//RootDSE/' -Scope Local }
if ($drive.Provider.Name -ne 'ActiveDirectory' -or $drive.Root.TrimEnd('/') -ne '//RootDSE') {
    throw 'Unexpected AD drive scope'
}
# Windows PowerShell 5.1 AD provider fails on -LiteralPath even for existing OUs.
# Never expand a DN into multiple targets through -Path.
if ($path.IndexOfAny([char[]]'*?[]`') -ge 0) { throw 'Unsafe AD provider path' }
try { $acl = Get-Acl -Path $path -ErrorAction Stop }
catch [System.Management.Automation.ItemNotFoundException] {
    if ($ensure -eq 'present') { throw }
    return @{current = $null; changes = @{}}
}
if ($acl -isnot [System.DirectoryServices.ActiveDirectorySecurity]) { throw 'Unexpected security descriptor' }
function Is-TargetRule($entry) {
    !$entry.IsInherited -and $entry.IdentityReference.Value -eq $sid.Value -and
        $entry.AccessControlType -eq $s.access_control_type -and $entry.ObjectType -eq $type -and
        $entry.InheritanceType -eq $s.active_directory_security_inheritance -and
        $entry.InheritedObjectType -eq $inherited
}
function Get-TargetRule {
    $acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]) |
        Where-Object { Is-TargetRule $_ }
}
$rules = @(Get-TargetRule)
if ($rules.Count -gt 1) { throw 'Ambiguous access rule' }
$current = $null
$changes = @{}
if ($rules.Count) {
    $current = @{
        path = $s.path
        identity_reference = $s.identity_reference
        access_control_type = $s.access_control_type
        object_type = $type.ToString()
        inherited_object_type = $inherited.ToString()
        active_directory_security_inheritance = $s.active_directory_security_inheritance
        active_directory_rights = @($rules[0].ActiveDirectoryRights.ToString() -split ', *')
    }
}
if ($ensure -eq 'present') {
    $rights = [System.DirectoryServices.ActiveDirectoryRights]($s.active_directory_rights -join ',')
    $rule = [System.DirectoryServices.ActiveDirectoryAccessRule]::new($sid, $rights, $s.access_control_type,
        $type, $s.active_directory_security_inheritance, $inherited)
    if ($rule.ObjectType -ne $type -or $rule.InheritedObjectType -ne $inherited) {
        throw 'Requested access mask would lose its object scope'
    }
    if (!$current) {
        $changes.ensure = @{old = 'absent'; new = 'present'}
    } elseif ($rules[0].ActiveDirectoryRights -ne $rights) {
        $changes.active_directory_rights = @{old = $current.active_directory_rights; new = $s.active_directory_rights}
    }
} elseif ($ensure -eq 'absent' -and $current) {
    $changes.ensure = @{old = 'present'; new = 'absent'}
}
if ($changes.Count) {
    # Simulate the .NET merge on a private DACL during preview.
    if (!$apply) {
        $copy = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $copy.SetSecurityDescriptorBinaryForm($acl.GetSecurityDescriptorBinaryForm(),
            [System.Security.AccessControl.AccessControlSections]::Access)
        $acl = $copy
    }
    function Get-Neighbors {
        foreach ($entry in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {
            if (Is-TargetRule $entry) { continue }
            @($entry.IdentityReference.Value,$entry.AccessControlType,$entry.ActiveDirectoryRights,
                $entry.ObjectType,$entry.InheritedObjectType,$entry.InheritanceFlags,$entry.PropagationFlags,
                $entry.IsInherited) -join ':'
        }
    }
    $before = @(Get-Neighbors) -join ';'
    if ($current) { $null = $acl.RemoveAccessRuleSpecific($rules[0]) }
    if ($ensure -eq 'present') { $null = $acl.AddAccessRule($rule) }
    $after = @(Get-TargetRule)
    if ($before -ne (@(Get-Neighbors) -join ';') -or
        ($ensure -eq 'absent' -and $after.Count) -or
        ($ensure -eq 'present' -and ($after.Count -ne 1 -or $after[0].ActiveDirectoryRights -ne $rights))) {
        throw 'Unsafe access rule merge'
    }
    if ($apply) { $null = Set-Acl -Path $path -AclObject $acl -Confirm:$false }
}
@{current = $current; changes = $changes}
