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

    precedence = 'Precedence'
    description = 'Description'
    display_name = 'DisplayName'
    protected_from_accidental_deletion = 'ProtectedFromAccidentalDeletion'
}
$policyName = $s.name
$rows = @(Get-ADFineGrainedPasswordPolicy @conn -Filter {Name -eq $policyName} `
    -Properties ProtectedFromAccidentalDeletion,DisplayName,Description)
$current = $null
$target = $policyName
$subjects = @()
$byName = $s.subject_format -eq 'name'
$subjectIds = @{}
if ($rows.Count) {
    $policy = $rows[0]
    if ($rows.Count -ne 1 -or $policy.Name -ne $policyName -or !$policy.DistinguishedName) {
        throw 'Ambiguous policy'
    }
    $target = $policy.DistinguishedName
    $subjects = @(foreach ($member in (Get-ADFineGrainedPasswordPolicySubject @conn -Identity $target)) {
        $label = $member.SamAccountName
        $id = $member.DistinguishedName
        if ($byName) { $label = $member.Name; $id = $member.DistinguishedName }
        if (!$label -or !$id -or $subjectIds.ContainsKey($label)) { throw 'Unresolved or duplicate policy subject' }
        $subjectIds[$label] = $id
        $label
    })
    $current = @{name = $policy.Name; subjects = $subjects}
    foreach ($key in $fields.Keys) {
        $property = $fields[$key]
        $value = $policy.$property
        if ($null -eq $value -and $key -notin 'display_name','description') { throw 'Incomplete policy' }
        if ($value -is [timespan]) { $value = $value.ToString('c') }
        $current[$key] = $value
    }
}
if ($ensure -eq 'absent' -and $current) {
    if ($current.protected_from_accidental_deletion -and !$s.remove_protection) { throw 'Protected policy' }
    $changes.ensure = @{old = 'present'; new = 'absent'}
    if ($apply) {
        if ($current.protected_from_accidental_deletion) {
            $null = Set-ADFineGrainedPasswordPolicy @conn -Identity $target -ProtectedFromAccidentalDeletion $false -Confirm:$false
        }
        $null = Remove-ADFineGrainedPasswordPolicy @conn -Identity $target -Confirm:$false
    }
} elseif ($ensure -eq 'present') {
    if (!$current) {
        $changes.ensure = @{old = 'absent'; new = 'present'}
        # Server 2022 can otherwise create a PSO with reversible encryption enabled.
        if (!(Has 'reversible_encryption_enabled')) {
            $params.ReversibleEncryptionEnabled = $false
            $changes.reversible_encryption_enabled = @{old = $null; new = $false}
        }
    }
    foreach ($key in $fields.Keys) {
        if (!(Has $key)) { continue }
        $old = $null
        if ($current) { $old = $current[$key] }
        $new = $value = $s.$key
        if ($key -in 'min_password_age','max_password_age','lockout_duration','lockout_observation_window') {
            $culture = [cultureinfo]::InvariantCulture
            if ($s.duration_format -eq 'dsc') { $culture = [cultureinfo]::CurrentCulture }
            $value = [timespan]::Parse($new, $culture)
            if ($value.Ticks -lt 0 -or $value.Ticks -gt [timespan]::FromDays(10675199).Ticks) {
                throw 'Duration outside DSC bounds'
            }
            $new = $value.ToString('c')
        }
        if ($key -in 'description','display_name' -and $new -eq '') {
            if (![string]::IsNullOrEmpty($old)) {
                $changes[$key] = @{old = $old; new = $null}
                $params['Clear'] = [string[]]($params['Clear'] + @($fields[$key]))
            }
        } elseif ($old -cne $new) {
            $changes[$key] = @{old = $old; new = $new}
            $params[$fields[$key]] = $value
        }
    }
    $add = $drop = @()
    if (Has 'subjects') {
        $add = @(foreach ($label in $s.subjects) {
            if ($byName) {
                $found = @(Get-ADObject @conn -Filter {Name -eq $label -and (ObjectClass -eq 'user' -or ObjectClass -eq 'group')} -Properties groupType)
                $labelProperty = 'Name'
            } else {
                # Resolve every SAM before any PSO write. Never reinterpret it as a SID/GUID.
                $found = @(Get-ADObject @conn -Filter {SamAccountName -eq $label} -Properties sAMAccountName,groupType)
                $labelProperty = 'SamAccountName'
            }
            if ($found.Count -ne 1 -or $found[0].$labelProperty -ne $label -or
                $found[0].ObjectClass -notin 'user','group' -or !$found[0].DistinguishedName) {
                throw 'Missing or ambiguous policy subject'
            }
            # SECURITY_ENABLED | GLOBAL (0x80000002), signed or unsigned.
            if ($found[0].ObjectClass -eq 'group' -and $found[0].groupType -notin -2147483646,2147483650) {
                throw 'Policy subject must be a global security group'
            }
            $id = $found[0].DistinguishedName
            if (!$subjectIds.ContainsKey($label)) { $id }
            elseif ($subjectIds[$label] -ne $id) { throw 'Subject identity mismatch' }
        })
        $drop = @(foreach ($label in $subjects) {
            if ($label -notin $s.subjects) { $subjectIds[$label] }
        })
        if ($add.Count -or $drop.Count) { $changes.subjects = @{old = $subjects; new = $s.subjects} }
    }
    if ($apply -and $changes.Count) {
        if (!$current) {
            $created = New-ADFineGrainedPasswordPolicy @conn -Name $policyName @params -PassThru -Confirm:$false
            if (!$created.DistinguishedName -or $created.Name -ne $policyName) { throw 'Unexpected new policy' }
            $target = $created.DistinguishedName
            # Confirm the setting on the new object before attaching any subjects.
            $saved = Get-ADFineGrainedPasswordPolicy @conn -Identity $target
            if ($saved.DistinguishedName -ne $target -or $saved.ReversibleEncryptionEnabled -isnot [bool] -or
                $saved.ReversibleEncryptionEnabled -ne $params.ReversibleEncryptionEnabled) {
                throw 'Unverified encryption setting on new policy'
            }
        } elseif ($params.Count) {
            $null = Set-ADFineGrainedPasswordPolicy @conn -Identity $target @params -Confirm:$false
        }
        if ($add.Count) { $null = Add-ADFineGrainedPasswordPolicySubject @conn -Identity $target -Subjects $add -Confirm:$false }
        if ($drop.Count) { $null = Remove-ADFineGrainedPasswordPolicySubject @conn -Identity $target -Subjects $drop -Confirm:$false }
    }
}
@{current = $current; changes = $changes}
