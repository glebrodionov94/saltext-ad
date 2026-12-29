Import-Module ActiveDirectory -ErrorAction Stop
$connection = @{}
if (Has 'credential') { $connection.Credential = Credential $s.credential }
if (Has 'domain_controller') { $connection.Server = $s.domain_controller }
$sam = $s.computer_name + '$'
# Provision with the process token; never put the blob in a PowerShell string,
# a child process command line, or a pipeline. No NETSETUP_PROVISION_REUSE.
function Write-JoinBlob($stream,$domain) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
public static class AdOfflineJoin {
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("netapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint NetProvisionComputerAccount(string domain, string machine,
        string ou, string dc, uint options, IntPtr binary, IntPtr size, out IntPtr text);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("netapi32.dll")]
    private static extern uint NetApiBufferFree(IntPtr buffer);
    public static void Write(Stream stream, string domain, string machine, string ou, string dc) {
        IntPtr text = IntPtr.Zero;
        byte[] buffer = null;
        try {
            uint error = NetProvisionComputerAccount(domain, machine,
                String.IsNullOrEmpty(ou) ? null : ou, String.IsNullOrEmpty(dc) ? null : dc,
                0, IntPtr.Zero, IntPtr.Zero, out text);
            if (error != 0 || text == IntPtr.Zero) throw new IOException();
            int bytes = 0;
            while (Marshal.ReadInt16(text, bytes) != 0) bytes = checked(bytes + 2);
            if (bytes == 0) throw new IOException();
            buffer = new byte[checked(bytes + 2)];
            Marshal.Copy(text, buffer, 0, bytes);
            stream.Write(buffer, 0, buffer.Length);
        } finally {
            if (buffer != null) {
                Array.Clear(buffer, 0, buffer.Length);
                Marshal.Copy(buffer, 0, text, buffer.Length);
            }
            if (text != IntPtr.Zero) NetApiBufferFree(text);
        }
    }
}
'@
    [AdOfflineJoin]::Write($stream,$domain,$s.computer_name,$s.path,$s.domain_controller)
}
# End native boundary
function Assert-Private($acl) {
    $sidType = [Security.Principal.SecurityIdentifier]
    $allowed = @($actor.Value,'S-1-5-18','S-1-5-32-544')
    if (!$acl.AreAccessRulesProtected -or $acl.GetOwner($sidType).Value -notin $allowed) {
        throw 'Private owner and protected ACL required'
    }
    $rules = $acl.GetAccessRules($true,$true,$sidType)
    if (!$rules.Count) { throw 'Empty ACL' }
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -notin $allowed) {
            throw 'Unexpected offline join file permission'
        }
    }
}
function Test-PrivateFile($file) {
    try { $attrs = [IO.File]::GetAttributes($file) }
    catch [IO.FileNotFoundException] { return $false }
    if ($attrs -band ([IO.FileAttributes]'Directory,ReparsePoint')) { throw 'Not a regular file' }
    Assert-Private ([IO.File]::GetAccessControl($file))
    return $true
}
function New-PrivateStream($file) {
    $security = [Security.AccessControl.FileSecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($actor,'FullControl','Allow'))
    $stream = [IO.FileStream]::new($file,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,
        [IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough,$security)
    try { Assert-Private ($stream.GetAccessControl()) }
    catch { $stream.Dispose(); throw }
    return $stream
}
function Get-Receipt($file,$guid) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $inputFile = [IO.File]::OpenRead($file)
    try {
        if (!$inputFile.Length) { throw 'Incomplete request' }
        $hash = [Convert]::ToBase64String($sha.ComputeHash($inputFile))
        return "$guid|$($sam.ToUpperInvariant())|$hash"
    } finally { $inputFile.Dispose(); $sha.Dispose() }
}
function Sync-Request {
    $actor = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $file = $s.request_file
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($file))
    if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS' -or [IO.Path]::GetFullPath($file) -ne $file) {
        throw 'Local NTFS required'
    }
    $dir = [IO.Directory]::GetParent($file)
    $chain = @()
    for ($cursor=$dir; $cursor; $cursor=$cursor.Parent) { $chain = @($cursor) + $chain }
    foreach ($ancestor in $chain) {
        if ([IO.File]::GetAttributes($ancestor.FullName) -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Reparse points prohibited'
        }
    }
    Assert-Private ($dir.GetAccessControl())
    $stage = $file + '.pending'
    $receipt = $file + '.receipt'
    $published = Test-PrivateFile $file
    $pending = Test-PrivateFile $stage
    $recorded = Test-PrivateFile $receipt
    if ($current) {
        if (!$recorded -or $published -eq $pending) { throw 'Missing or conflicting offline request' }
        $source = $stage
        if ($published) { $source = $file }
        if ([IO.File]::ReadAllText($receipt) -cne (Get-Receipt $source $id)) { throw 'Invalid receipt' }
        if ($published) { return $found }
    } elseif ($published -or $pending -or $recorded) { throw 'Request path already in use' }
    $changes.request_file = @{old=$false;new=$true}
    if (!$apply) { return $found }
    $account = $found
    if (!$current) {
        $domain = (Get-ADDomain @connection).DNSRoot
        if (!$domain) { throw 'Unknown account domain' }
        # Reserve before contacting the provisioning API. Uncertain failures
        # leave an exclusive pending marker and never cause automatic replay.
        $stream = New-PrivateStream $stage
        try {
            Write-JoinBlob $stream $domain
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        $account = Read-Computer
        if (!$account) { throw 'Provisioned identity not confirmed' }
        $bytes = [Text.Encoding]::ASCII.GetBytes((Get-Receipt $stage $account.id))
        $stream = New-PrivateStream $receipt
        try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
        finally { $stream.Dispose() }
    }
    [IO.File]::Move($stage,$file)
    return $account
}
# Use an exact LDAP match; do not reinterpret SID- or GUID-shaped SAM names.
$escaped = $sam.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
$attributes = @{
    location = 'location'
    description = 'description'
    display_name = 'displayName'
    user_principal_name = 'userPrincipalName'
    manager = 'managedBy'
    dns_host_name = 'dNSHostName'
    service_principal_names = 'servicePrincipalName'
}
$bySam = !(Has 'computer_name_format') -or $s.computer_name_format -eq 'SamAccountName'
function Read-Computer {
    $properties = [string[]]@($attributes.Values | Where-Object { $_ -ne 'servicePrincipalName' }) + @('ServicePrincipalNames')
    if ($bySam) {
        $rows = @(Get-ADComputer @connection -LDAPFilter "(sAMAccountName=$escaped)" -Properties $properties)
    } else {
        try { $rows = @(Get-ADComputer @connection -Identity $s.computer_name -Properties $properties) }
        catch {
            if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') { return }
            throw
        }
    }
    if (!$rows.Count) { return }
    if ($rows.Count -gt 1) { throw 'Ambiguous account' }
    $row = $rows[0]
    $id = $row.ObjectGUID
    if (!$id -or $row.ObjectClass -ne 'computer' -or !$row.SamAccountName -or
        ($bySam -and $row.SamAccountName -ne $sam) -or
        (!$bySam -and [string]$row.($s.computer_name_format) -ne $s.computer_name)) {
        throw 'Unexpected account identity'
    }
    $dn = [string]$row.DistinguishedName
    if ($dn -notmatch '^(?:\\.|[^,\\])+, *(.+)$') { throw 'Missing account parent' }
    $current = @{
        computer_name = ([string]$row.SamAccountName -replace '\$$','')
        distinguished_name = $dn
        path = $Matches[1]
        sam_account_name = $row.SamAccountName
        sid = [string]$row.SID
        enabled = $row.Enabled
    }
    foreach ($key in $attributes.Keys) {
        $property = $attributes[$key]
        $value = $row.$property
        if ($key -in @('service_principal_names')) {
            if ($row.PSObject.Properties['ServicePrincipalNames']) { $value = $row.ServicePrincipalNames }
            $current[$key] = [string[]]@($value | Where-Object { $_ })
            continue
        }
        $current[$key] = [string]$value
    }
    return @{id=$id; snapshot=$current}
}
$found = Read-Computer
$current = $found.snapshot
$id = $found.id
$before = $current
$moveCreated = $false
$changes = @{}
if ($ensure -eq 'absent' -and $current) {
    $changes.ensure = @{old='present'; new='absent'}
    if ($apply) { $null = Remove-ADComputer @connection -Identity $id -Confirm:$false }
}
if ($ensure -eq 'present') {
    if (!$current -and !$bySam) { throw 'Creation requires a SAM name' }
    $manager = $s.manager
    if ($manager) {
        if ($manager -match '^(?:[a-z][a-z0-9-]*=|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$)') {
            $contacts = @(Get-ADObject @connection -Identity $manager)
        } else {
            $keyName = 'sAMAccountName'
            if ($manager -match '^S-1-\d+(-\d+)+$') { $keyName = 'objectSid' }
            $value = $manager.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
            $contacts = @(Get-ADObject @connection -LDAPFilter "($keyName=$value)")
        }
        if ($contacts.Count -ne 1 -or $contacts[0].ObjectClass -notin @('group','user') -or !$contacts[0].DistinguishedName) {
            throw 'Manager must resolve to one user or group'
        }
        $manager = $contacts[0].DistinguishedName
    }
    if (!$current) {
        $changes.ensure = @{old='absent'; new='present'}
        $restoreId = $null
        if ($s.restore_from_recycle_bin) {
            $filter = "(&(isDeleted=TRUE)(!(isRecycled=TRUE))(objectClass=computer)(|(msDS-LastKnownRDN=$($escaped.TrimEnd('$')))(sAMAccountName=$escaped)))"
            $dead = @(Get-ADObject @connection -LDAPFilter $filter -IncludeDeletedObjects -Properties 'msDS-LastKnownRDN','sAMAccountName','isDeleted','isRecycled')
            if ($dead.Count) {
                $candidate = $dead[0]
                if ($dead.Count -ne 1 -or !$candidate.ObjectGUID -or $candidate.ObjectClass -ne 'computer' -or
                    !$candidate.isDeleted -or $candidate.isRecycled -or $candidate.SamAccountName -ne $sam) {
                    throw 'Ambiguous or unsafe recovery target'
                }
                $restoreId = $candidate.ObjectGUID
                $changes.restore_from_recycle_bin = @{old=$null;new=[string]$restoreId}
                if ($apply) {
                    $restoring = @{Identity=$restoreId; Confirm=$false}
                    if (Has 'path') { $restoring.TargetPath = $s.path }
                    $null = Restore-ADObject @connection @restoring
                    $found = Read-Computer
                    if (!$found -or $found.id -ne $restoreId) { throw 'Recovery not confirmed' }
                    $current = $found.snapshot
                    $id = $found.id
                }
            }
        }
    }
    if (Has 'request_file') {
        $found = Sync-Request
        $current = $found.snapshot
        $id = $found.id
        if ($apply -and !$current) { throw 'Missing offline identity' }
    }
    $params = @{}
    $replace = @{}
    $clear = @()
    if (!$current) {
        $params.Name = $s.computer_name
        $params.SamAccountName = $sam
        if (Has 'path') { $params.Path = $s.path }
        if (Has 'enabled_on_creation') { $params.Enabled = $s.enabled_on_creation }
    } elseif ((Has 'path') -and $s.path -ne $current.path) {
        if ($before) { $changes.path = @{old=$current.path; new=$s.path} }
        else { $moveCreated = $true }
    }
    foreach ($key in $attributes.Keys) {
        if (!(Has $key)) { continue }
        $property = $attributes[$key]
        $wanted = $s.$key
        if ($key -eq 'manager') { $wanted = $manager }
        $old = $null
        if ($current) { $old = $current[$key] }
        if ($key -in @('service_principal_names')) {
            $wanted = [string[]]$wanted
            if ($current -and $old.Count -eq $wanted.Count -and !(
                Compare-Object $old $wanted
            )) { continue }
            if ($wanted.Count) { $replace[$property] = $wanted }
            elseif ($current) { $clear += $property }
            if ($before) { $changes[$key] = @{old=$old; new=$wanted} }
            continue
        }
        if ($current -and $old -ceq $wanted) { continue }
        if ($wanted.Length) { $replace[$property] = $wanted }
        elseif ($current) { $clear += $property }
        if ($before) { $changes[$key] = @{old=$old; new=$wanted} }
    }
    if ($apply -and $changes.Count) {
        if (!$current) {
            if ($replace.Count) { $params.OtherAttributes = $replace }
            $null = New-ADComputer @connection @params
        } else {
            if ($replace.Count) { $params.Replace = $replace }
            if ($clear.Count) { $params.Clear = [string[]]$clear }
            if ($params.Count) { $null = Set-ADComputer @connection @params -Identity $id }
            if ($changes.path -or $moveCreated) { $null = Move-ADObject @connection -Identity $id -TargetPath $s.path }
        }
    }
}
@{current=$before; changes=$changes}
