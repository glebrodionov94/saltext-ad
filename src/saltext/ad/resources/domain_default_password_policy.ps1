Import-Module ActiveDirectory
$conn = @{}
if (Has 'domain_controller') { $conn.Server = $s.domain_controller }
if (Has 'credential') { $conn.Credential = Credential $s.credential }
$changes = @{}
$params = @{}
$fields = @{
    complexity_enabled = 'ComplexityEnabled'
    reversible_encryption_enabled = 'ReversibleEncryptionEnabled'
    min_password_length = 'MinPasswordLength'
    password_history_count = 'PasswordHistoryCount'
    lockout_threshold = 'LockoutThreshold'
    lockout_duration = 'LockoutDuration'
    lockout_observation_window = 'LockoutObservationWindow'
    min_password_age = 'MinPasswordAge'
    max_password_age = 'MaxPasswordAge'
}
$conn.Identity = $s.domain_name
$policy = Get-ADDefaultDomainPasswordPolicy @conn
$current = @{domain_name = $s.domain_name}
foreach ($key in $fields.Keys) {
    $property = $fields[$key]
    $value = $policy.$property
    if ($null -eq $value) { throw 'Incomplete domain policy' }
    $duration = $key -in 'lockout_duration','lockout_observation_window','min_password_age','max_password_age'
    if ($duration) {
        if ($value -isnot [timespan]) { throw 'Invalid policy duration' }
        # Match ConvertFrom-TimeSpan (Minutes), including midpoint-to-even rounding.
        $value = [uint32]$value.TotalMinutes
    }
    $current[$key] = $value
    if ($ensure -eq 'present' -and (Has $key) -and $value -ne $s.$key) {
        $changes[$key] = @{old = $value; new = $s.$key}
        $params[$property] = if ($duration) { [timespan]::FromMinutes($s.$key) } else { $s.$key }
    }
}
if ($apply -and $params.Count) {
    $null = Set-ADDefaultDomainPasswordPolicy @conn @params -Confirm:$false
}
@{current = $current; changes = $changes}
