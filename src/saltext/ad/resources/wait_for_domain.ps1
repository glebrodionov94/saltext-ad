if ($s.discovery_method -ne 'FindOne') { Import-Module ActiveDirectory }
$discover = @{DomainName=$s.domain_name; Discover=$true; ForceDiscover=$true; Service='ADWS'}
if (Has 'site_name') { $discover.SiteName = $s.site_name }
$auth = @{}
if (Has 'credential') { $auth.Credential = Credential $s.credential }
function Ready {
    try {
        if ($s.discovery_method -eq 'FindOne') {
            if ($auth.Credential) {
                $context = [System.DirectoryServices.ActiveDirectory.DirectoryContext]::new(
                    'Domain', $s.domain_name, $auth.Credential.UserName, $auth.Credential.GetNetworkCredential().Password)
            } else {
                $context = [System.DirectoryServices.ActiveDirectory.DirectoryContext]::new('Domain', $s.domain_name)
            }
            $dc = if ($s.site_name) {
                [System.DirectoryServices.ActiveDirectory.DomainController]::FindOne($context, $s.site_name)
            } else {
                [System.DirectoryServices.ActiveDirectory.DomainController]::FindOne($context)
            }
            if (!$dc) { return $false }
            try {
                $observation.site_name = $dc.SiteName
                return $true
            } finally { $dc.Dispose() }
        }
        $dc = Get-ADDomainController @discover
        if (!$dc.HostName) { return $false }
        if ($dc.Domain -ne $s.domain_name) { throw 'Wrong domain' }
        if ($s.site_name -and $dc.Site -ne $s.site_name) { return $false }
        $domain = Get-ADDomain -Identity $s.domain_name -Server $dc.HostName @auth
        if ($domain.DNSRoot -ne $s.domain_name) { throw 'Unexpected DNS root' }
        $observation.site_name = $dc.Site
        return $true
    } catch {
        $problem = $_.Exception
        if ($problem -is [System.Management.Automation.MethodInvocationException] -and $problem.InnerException) {
            $problem = $problem.InnerException
        }
        $kind = $problem.GetType().Name
        if ($_.Exception.NativeErrorCode -eq 1355 -or $_.Exception.ErrorCode -eq 1355) { return $false }
        if ($kind -in 'ADServerDownException','ADIdentityNotFoundException','ActiveDirectoryObjectNotFoundException') {
            return $false
        }
        if ($s.wait_for_valid_credentials -and $kind -in 'AuthenticationException','ADAuthenticationException') {
            return $false
        }
        throw
    }
}
$timeout = 300
if (Has 'wait_timeout') { $timeout = $s.wait_timeout }
$timer = [Diagnostics.Stopwatch]::StartNew()
$limit = [int]$s.restart_count
$observation = @{site_name=$null}
$available = Ready
$current = @{
    domain_name=$s.domain_name; site_name=$observation.site_name; is_available=$available
    wait_timeout=$timeout; restart_count=$limit; wait_for_valid_credentials=[bool]$s.wait_for_valid_credentials
}
$changes = @{}
$reply = @{current=$current; changes=$changes}
if ($ensure -eq 'get') { return $reply }
if (!$available) {
    $changes.is_available = @{old=$false; new=$true}
    if (!$apply) { return $reply }
    while (!$available) {
        $remaining = $timeout * 1000 - $timer.ElapsedMilliseconds
        if ($remaining -le 0) { break }
        Start-Sleep -Milliseconds ([Math]::Min([long]5000, [long]$remaining))
        $available = Ready
    }
}
if (!$limit) {
    if (!$available) { throw 'Domain wait expired' }
    return $reply
}
# Only an explicitly positive budget enables local persistent bookkeeping.
$path = 'HKLM:\SOFTWARE\SaltextAD\WaitForDomain'
$scope = ($s.domain_name + ':' + $s.site_name).ToUpperInvariant()
$hash = [Security.Cryptography.SHA256]::Create()
try {
    $key = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($scope))).Replace('-', '')
} finally { $hash.Dispose() }
$lock = [Threading.Mutex]::new($false, 'Global\SaltextAD.WaitForDomain')
$held = $false
try {
    $held = $lock.WaitOne(5000)
    if (!$held) { throw 'Busy restart counter' }
    $exists = Test-Path -LiteralPath $path
    $attempts = 0
    if ($exists) {
        $record = Get-ItemProperty -LiteralPath $path
        if ($null -ne $record.$key) { $attempts = $record.$key }
    }
    if ($attempts -isnot [int] -or $attempts -lt 0 -or $attempts -gt 10) { throw 'Invalid restart counter' }
    if ($available) {
        if ($attempts) {
            $changes.restart_attempts = @{old=$attempts; new=0}
            if ($apply) { Remove-ItemProperty -LiteralPath $path -Name $key }
        }
    } else {
        if ($attempts -ge $limit) { throw 'Restart budget exhausted' }
        if (!$exists) { $null = New-Item -Path $path -Force }
        $null = New-ItemProperty -LiteralPath $path -Name $key -Value ($attempts + 1) -PropertyType DWord -Force
        $reply.reboot_required = $true
        $reply.reboot_requested = $true
    }
} finally {
    if ($held) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
$reply
