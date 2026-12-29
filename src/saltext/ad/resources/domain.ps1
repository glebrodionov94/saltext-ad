$machine = Get-CimInstance -ClassName Win32_ComputerSystem
if ($machine.DomainRole -notin 2,3,4,5) { throw 'Expected a server' }
$pending = Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\LocatorDCPromoPreRebootHint'
if ($pending -and $ensure -ne 'get') {
    throw 'Promotion pending'
}
$changes = @{}
$current = $null
$target = $s.domain_name
$type = 'ChildDomain'
if (Has 'domain_type') { $type = $s.domain_type }
if ($s.parent_domain_name -and $type -eq 'ChildDomain') { $target += '.' + $s.parent_domain_name }
if ($pending) {
    $current = @{
        domain_name=$s.domain_name; domain_type=$type; parent_domain_name=$s.parent_domain_name
        promotion_pending=$true; domain_exist=$true; dns_root=$null; forest=$null; domain_net_bios_name=$null
        database_path=$null; log_path=$null; sysvol_path=$null; domain_mode=$null; forest_mode=$null
    }
} elseif ($machine.DomainRole -ge 4) {
    if ($machine.Domain -ne $target) { throw 'Different local domain' }
    Import-Module ActiveDirectory
    $domain = Get-ADDomain -Identity $target -Server localhost
    $forest = Get-ADForest -Identity $domain.Forest -Server localhost
    if ($domain.DNSRoot -ne $target -or !$forest.Name) { throw 'Domain lookup failed' }
    if ($type -eq 'TreeDomain' -and $forest.Name -ne $s.parent_domain_name) {
        throw 'Different local forest'
    }
    function Mode($value) {
        [string]$value -replace '(Domain|Forest)$','' -replace '^Windows','Win' -replace '^Win2016$','WinThreshold'
    }
    $current = @{
        domain_name=$s.domain_name; domain_type=$type; domain_exist=$true; dns_root=$domain.DNSRoot
        parent_domain_name=$domain.ParentDomain; forest=$forest.Name
        domain_net_bios_name=$domain.NetBIOSName
        domain_mode=Mode $domain.DomainMode
        forest_mode=Mode $forest.ForestMode
    }
    $ntds = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    $netlogon = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    if (!$netlogon.SysVol -or !(Test-Path -LiteralPath ($netlogon.SysVol + '\' + $target) -PathType Container)) {
        throw 'Missing domain SYSVOL'
    }
    $current.database_path = $ntds.'DSA Working Directory'
    $current.log_path = $ntds.'Database log files path'
    $current.sysvol_path = $netlogon.SysVol -replace '\\sysvol$', ''
} elseif ($ensure -eq 'get') {
    $current = @{
        domain_name=$s.domain_name; domain_type=$type; parent_domain_name=$s.parent_domain_name
        domain_exist=$false; dns_root=$null; forest=$null; domain_net_bios_name=$null
        database_path=$null; log_path=$null; sysvol_path=$null; domain_mode=$null; forest_mode=$null
    }
} elseif ($ensure -eq 'present') {
    if ($machine.PartOfDomain -and !$s.parent_domain_name) { throw 'Cannot create forest on joined server' }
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
        if (Has 'dns_delegation_credential') {
            $params.DnsDelegationCredential = Credential $s.dns_delegation_credential
            $params.CreateDnsDelegation = $true
        }
        if (Has 'domain_mode') { $params.DomainMode = $s.domain_mode }
        if ($s.parent_domain_name) {
            $params.Credential = Credential $s.credential
            $params.NewDomainName = $s.domain_name
            $params.ParentDomainName = $s.parent_domain_name
            $params.DomainType = $type
            if (Has 'domain_net_bios_name') { $params.NewDomainNetBiosName = $s.domain_net_bios_name }
            $result = Install-ADDSDomain @params
        } else {
            $params.DomainName = $target
            if (Has 'domain_net_bios_name') { $params.DomainNetBiosName = $s.domain_net_bios_name }
            if (Has 'forest_mode') { $params.ForestMode = $s.forest_mode }
            $result = Install-ADDSForest @params
        }
        if ($result.Status -eq 'Error') { throw 'Deployment failed' }
        return @{current=$null; changes=$changes; reboot_required=$true; reboot_requested=((Has 'suppress_reboot') -and !$s.suppress_reboot)}
    }
}
@{current=$current; changes=$changes}
