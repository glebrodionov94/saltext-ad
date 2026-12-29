$machine = Get-CimInstance -ClassName Win32_ComputerSystem
if ($machine.DomainRole -notin 2,3,4,5) { throw 'Expected a server' }
if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\LocatorDCPromoPreRebootHint') {
    throw 'Promotion pending'
}
$changes = @{}
$current = $null
if ($machine.PartOfDomain -and $machine.Domain -ne $s.domain_name) { throw 'Different local domain' }
if ($machine.DomainRole -ge 4) {
    if (!$machine.Name -or $machine.Domain -ne $s.domain_name) { throw 'Invalid local DC' }
    $ntds = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    $netlogon = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $dns = @(Get-Service | Where-Object { $_.Name -eq 'DNS' })
    $reply = & "$PSScriptRoot\read_only_domain_controller_account.ps1" $machine.Name
    $current = $reply.current
    $changes = $reply.changes
    $current.installation_media_path = $null
    $current.use_existing_account = [bool]$s.use_existing_account
    $current.install_dns = $dns.Count -gt 0
    $current.database_path = $ntds.'DSA Working Directory'
    $current.log_path = $ntds.'Database log files path'
    $current.sysvol_path = $netlogon.SysVol -replace '\\sysvol$', ''
} elseif ($ensure -eq 'get') {
    $current = @{
        domain_name=$s.domain_name; ensure=$false; install_dns=$false; is_global_catalog=$false
        read_only_replica=$false; site_name=$null; flexible_single_master_operation_role=$null
        database_path=$null; log_path=$null; sysvol_path=$null; installation_media_path=$null
        delegated_administrator_account_name=$null; allow_password_replication_account_name=$null
        deny_password_replication_account_name=$null; use_existing_account=[bool]$s.use_existing_account
    }
} elseif ($ensure -eq 'present') {
    Import-Module ActiveDirectory
    $auth = @{}
    if (Has 'credential') { $auth.Credential = Credential $s.credential }
    $domain = Get-ADDomain -Identity $s.domain_name -Server $s.domain_name @auth
    if ($domain.DNSRoot -ne $s.domain_name -or !$domain.PDCEmulator) { throw 'Invalid domain' }
    $auth.Server = $domain.PDCEmulator
    if ($s.delegated_administrator_account_name -like '*\*' -and
        $s.delegated_administrator_account_name.Split('\')[0] -ne $domain.NetBIOSName) {
        throw 'Unexpected delegate domain'
    }
    if ($ensure -eq 'present' -and (Has 'site_name')) {
        $site = Get-ADReplicationSite -Identity $s.site_name @auth
        if ($site.Name -ne $s.site_name) { throw 'Site unavailable' }
    }
    if ($s.use_existing_account) {
        $node = $machine.Name
        $staged = @(Get-ADDomainController -Filter {Name -eq $node} @auth)
        if (!$node -or $staged.Count -ne 1 -or $staged[0].Name -ne $node -or
            $staged[0].Domain -ne $s.domain_name -or !$staged[0].IsReadOnly) {
            throw 'No matching staged RODC'
        }
        $account = Get-ADComputer -Identity $staged[0].ComputerObjectDN @auth
        if ($account.Enabled -ne $false) { throw 'Expected a disabled staged account' }
    }
    if (!$s.allow_deployment -or $s.safe_mode_administrator_password -isnot [string]) {
        throw 'Explicit deployment authorization and DSRM password required'
    }
    $changes.ensure = @{old='absent'; new='present'}
    if ($apply) {
        Import-Module ADDSDeployment
        $params = @{
            Force = $true
            NoRebootOnCompletion = $true
            SafeModeAdministratorPassword = Secure $s.safe_mode_administrator_password
        }
        if (Has 'database_path') { $params.DatabasePath = $s.database_path }
        if (Has 'log_path') { $params.LogPath = $s.log_path }
        if (Has 'sysvol_path') { $params.SysvolPath = $s.sysvol_path }
        $params.DomainName = $s.domain_name
        $params.Credential = $auth.Credential
        if (Has 'site_name') { $params.SiteName = $s.site_name }
        if (Has 'installation_media_path') { $params.InstallationMediaPath = $s.installation_media_path }
        if ($s.use_existing_account) { $params.UseExistingAccount = $true }
        if ($s.read_only_replica) { $params.ReadOnlyReplica = $true }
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
        $result = Install-ADDSDomainController @params
        if ($result.Status -eq 'Error') { throw 'Deployment failed' }
        return @{current=$null; changes=$changes; reboot_required=$true; reboot_requested=((Has 'suppress_reboot') -and !$s.suppress_reboot)}
    }
}
@{current=$current; changes=$changes}
