# The local DC resource also uses this reconciler after promotion.
$localDC = $args.Count -eq 1
$node = $s.domain_controller_account_name
if ($localDC) { $node = $args[0] }
if (!$node) { throw 'Missing computer name' }
Import-Module ActiveDirectory
$auth = @{}
if (Has 'credential') { $auth.Credential = Credential $s.credential }
$domain = Get-ADDomain -Identity $s.domain_name -Server $s.domain_name @auth
if ($domain.DNSRoot -ne $s.domain_name -or !$domain.PDCEmulator) { throw 'Invalid domain' }
$auth.Server = $domain.PDCEmulator
$delegate = $s.delegated_administrator_account_name
if ($delegate -like '*\*') {
    $prefix, $delegate = $delegate.Split('\')
    if ($prefix -ne $domain.NetBIOSName) { throw 'Unexpected delegate domain' }
}
if ($ensure -eq 'present' -and (Has 'site_name')) {
    $site = Get-ADReplicationSite -Identity $s.site_name @auth
    if ($site.Name -ne $s.site_name) { throw 'Site unavailable' }
}
$changes = @{}
$matchesDC = @(Get-ADDomainController -Filter {Name -eq $node} @auth)
if (!$matchesDC.Count) {
    if ($localDC) { throw 'Local DC not found' }
    if ($ensure -eq 'get') {
        return @{changes=$changes; current=@{
            domain_name=$s.domain_name; domain_controller_account_name=$node; ensure=$false
            enabled=$false; site_name=$null; is_global_catalog=$false
            delegated_administrator_account_name=$null; allow_password_replication_account_name=$null
            deny_password_replication_account_name=$null
        }}
    }
    if ($ensure -eq 'present') {
        $changes.ensure = @{old='absent'; new='present'}
        if ($apply) {
            Import-Module ADDSDeployment
            $params = @{
                DomainControllerAccountName=$node; DomainName=$s.domain_name
                SiteName=$s.site_name; Credential=$auth.Credential; Force=$true
                ReplicationSourceDC=$domain.PDCEmulator
            }
            if (Has 'is_global_catalog') { $params.NoGlobalCatalog = !$s.is_global_catalog }
            if (Has 'install_dns') { $params.InstallDns = $s.install_dns }
            if (Has 'delegated_administrator_account_name') {
                $params.DelegatedAdministratorAccountName = $s.delegated_administrator_account_name
            }
            if (Has 'allow_password_replication_account_name') {
                $params.AllowPasswordReplicationAccountName = $s.allow_password_replication_account_name
            }
            if (Has 'deny_password_replication_account_name') {
                $params.DenyPasswordReplicationAccountName = $s.deny_password_replication_account_name
            }
            $result = Add-ADDSReadOnlyDomainControllerAccount @params
            if ($result.Status -eq 'Error') { throw 'Staging failed' }
        }
    }
    return @{current=$null; changes=$changes}
}
$dc = $matchesDC[0]
if ($matchesDC.Count -ne 1 -or $dc.Name -ne $node -or $dc.Domain -ne $s.domain_name -or
    $dc.IsReadOnly -isnot [bool] -or $dc.IsGlobalCatalog -isnot [bool] -or !$dc.Site) {
    throw 'Unexpected controller'
}
if (!$localDC -and !$dc.IsReadOnly) { throw 'Not an RODC' }
$current = @{
    ensure=$true; delegated_administrator_account_name=$null
    allow_password_replication_account_name=$null; deny_password_replication_account_name=$null
    domain_name=$dc.Domain; domain_controller_account_name=$dc.Name
    site_name=$dc.Site; is_global_catalog=$dc.IsGlobalCatalog; read_only_replica=$dc.IsReadOnly
}
if ($dc.IsReadOnly) {
    $computer = Get-ADComputer -Identity $dc.ComputerObjectDN -Properties ManagedBy @auth
    if ($computer.Enabled -isnot [bool]) { throw 'Incomplete computer' }
    $current.enabled = $computer.Enabled
    $current.delegated_administrator_account_name = $null
    if ($computer.ManagedBy) {
        $owner = Get-ADObject -Identity $computer.ManagedBy -Properties sAMAccountName @auth
        if (!$owner.sAMAccountName) { throw 'Unknown delegate' }
        $current.delegated_administrator_account_name = $owner.sAMAccountName
    }
    $lists = @{
        allow_password_replication_account_name = @(Get-ADDomainControllerPasswordReplicationPolicy -Allowed -Identity $dc @auth)
        deny_password_replication_account_name = @(Get-ADDomainControllerPasswordReplicationPolicy -Denied -Identity $dc @auth)
    }
    foreach ($key in $lists.Keys) {
        $current[$key] = @(foreach ($member in $lists[$key]) {
            if (!$member.SamAccountName -or !$member.DistinguishedName) { throw 'Unknown policy member' }
            $member.SamAccountName
        })
    }
}
if ($localDC) {
    $current.flexible_single_master_operation_role = @(foreach ($role in $dc.OperationMasterRoles) { [string]$role })
}
if ($ensure -eq 'get') { return @{current=$current; changes=$changes} }
if ((Has 'read_only_replica') -and $dc.IsReadOnly -ne $s.read_only_replica) { throw 'Immutable replica type' }
if ($s.use_existing_account -and !$dc.IsReadOnly) { throw 'Expected staged RODC' }
foreach ($key in 'site_name','is_global_catalog','delegated_administrator_account_name') {
    $desired = $s.$key
    if ($key -eq 'delegated_administrator_account_name') { $desired = $delegate }
    if ((Has $key) -and $current[$key] -ne $desired) { $changes[$key] = @{old=$current[$key]; new=$desired} }
}
if ($changes.is_global_catalog) {
    $ntds = Get-ADObject -Identity $dc.NTDSSettingsObjectDN -Properties options @auth
    if ($null -eq $ntds.options) { throw 'Cannot read GC options' }
    $flags = [int]$ntds.options -band (-bnot 1)
    if ($s.is_global_catalog) { $flags = $flags -bor 1 }
}
function Principal($sam) {
    # Python restricts values to bare SAM names without LDAP metacharacters.
    $obj = @(Get-ADObject -LDAPFilter "(sAMAccountName=$sam)" @auth)
    if ($obj.Count -ne 1 -or !$obj[0].DistinguishedName) { throw 'Unknown principal' }
    $obj[0].DistinguishedName
}
if ($changes.delegated_administrator_account_name) { $manager = Principal $delegate }
$operations = @{}
if ($dc.IsReadOnly) {
    foreach ($key in 'deny_password_replication_account_name','allow_password_replication_account_name') {
        if (!(Has $key)) { continue }
        $remove = @(foreach ($member in $lists[$key]) {
            if ($member.SamAccountName -notin $s.$key) { $member.DistinguishedName }
        })
        $add = @(foreach ($sam in $s.$key) { if ($sam -notin $current[$key]) { Principal $sam } })
        if ($remove.Count -or $add.Count) {
            $changes[$key] = @{old=$current[$key]; new=$s.$key}
            $param = if ($key -like 'deny*') { 'DeniedList' } else { 'AllowedList' }
            $operations[$param] = @{add=$add; remove=$remove}
        }
    }
}
$transfers = @{}
if ($localDC -and $s.flexible_single_master_operation_role.Count) {
    if ($dc.IsReadOnly -or !$s.allow_role_transfer) { throw 'Cannot transfer roles' }
    $owned = $current.flexible_single_master_operation_role
    foreach ($role in $s.flexible_single_master_operation_role) {
        if ($role -in $owned) { continue }
        $owner = $domain.$role
        if ($role -in 'SchemaMaster','DomainNamingMaster') {
            $owner = (Get-ADForest @auth).$role
        }
        if (!$owner) { throw 'Cannot locate FSMO owner' }
        $transfers[$role] = $owner
    }
    if ($transfers.Count) {
        $changes.flexible_single_master_operation_role = @{old=$owned; new=@($owned) + @($transfers.Keys | Sort-Object)}
    }
}
if ($apply) {
    if ($changes.is_global_catalog) {
        $null = Set-ADObject -Identity $dc.NTDSSettingsObjectDN -Replace @{options=$flags} @auth
    }
    if ($changes.delegated_administrator_account_name) {
        $null = Set-ADComputer -Identity $dc.ComputerObjectDN -ManagedBy $manager @auth
    }
    # Finish both restrictions before relaxing either policy, even on partial failure.
    if ($operations.DeniedList.add.Count) {
        $null = Add-ADDomainControllerPasswordReplicationPolicy -Identity $dc -DeniedList $operations.DeniedList.add @auth
    }
    if ($operations.AllowedList.remove.Count) {
        $null = Remove-ADDomainControllerPasswordReplicationPolicy -Identity $dc -AllowedList $operations.AllowedList.remove @auth -Confirm:$false
    }
    if ($operations.DeniedList.remove.Count) {
        $null = Remove-ADDomainControllerPasswordReplicationPolicy -Identity $dc -DeniedList $operations.DeniedList.remove @auth -Confirm:$false
    }
    if ($operations.AllowedList.add.Count) {
        $null = Add-ADDomainControllerPasswordReplicationPolicy -Identity $dc -AllowedList $operations.AllowedList.add @auth
    }
    if ($changes.site_name) {
        $null = Move-ADDirectoryServer -Identity $dc -Site $s.site_name @auth
    }
    foreach ($role in $transfers.Keys) {
        $null = Move-ADDirectoryServerOperationMasterRole -Identity $node -OperationMasterRole $role `
            -Server $transfers[$role] -Credential $auth.Credential -Confirm:$false
    }
}
@{current=$current; changes=$changes}
