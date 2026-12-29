if ($apply -or $ensure -ne 'get') { throw 'Read only' }
Import-Module ActiveDirectory -ErrorAction Stop
$conn = @{Server=$s.domain_name; ErrorAction='Stop'}
if (Has 'credential') { $conn.Credential = Credential $s.credential }
if (Has 'domain_controller') { $conn.Server = $s.domain_controller }
$domain = Get-ADDomain @conn
if (!$domain.DNSRoot -or $domain.DNSRoot -ne $s.domain_name) { throw 'Unexpected domain' }
$sam = $s.user_name
$users = @(Get-ADUser @conn -Filter {SamAccountName -eq $sam} -Properties 'msDS-ResultantPSO')
if (!$users.Count) { return @{current=$null; changes=@{}} }
$user = $users[0]
if ($users.Count -ne 1 -or $user.SamAccountName -ne $sam -or !$user.ObjectGUID -or $user.ObjectClass -ne 'user') { throw 'Invalid account' }
$winner = @(Get-ADUserResultantPasswordPolicy @conn -Identity $user.ObjectGUID)
$dn = $user.'msDS-ResultantPSO'
$current = @{user_name=$user.SamAccountName; domain_name=$domain.DNSRoot; object_guid=[string]$user.ObjectGUID;
    source='domain_default'; policy_name=$null; precedence=$null}
if ($winner.Count -or $dn) {
    if (!$dn -or $winner.Count -ne 1 -or $winner[0].DistinguishedName -ne $dn -or !$winner[0].Name -or !$winner[0].Precedence) {
        throw 'Inconsistent resultant policy'
    }
    $policy = $winner[0]
    $current.source = 'fine_grained'
    $current.policy_name = $policy.Name
    $current.precedence = $policy.Precedence
} else {
    $policy = Get-ADDefaultDomainPasswordPolicy @conn -Identity $domain.DNSRoot
}
$fields = @{min_password_length='MinPasswordLength';password_history_count='PasswordHistoryCount';
    complexity_enabled='ComplexityEnabled';reversible_encryption_enabled='ReversibleEncryptionEnabled';
    lockout_threshold='LockoutThreshold'; lockout_duration='LockoutDuration';
    lockout_observation_window='LockoutObservationWindow';min_password_age='MinPasswordAge';max_password_age='MaxPasswordAge'}
foreach ($key in $fields.Keys) {
    $value = $policy.($fields[$key])
    if ($null -eq $value) { throw 'Incomplete effective policy' }
    if ($value -is [timespan]) { $value = $value.ToString('c') }
    $current[$key] = $value
}
@{current=$current; changes=@{}}
