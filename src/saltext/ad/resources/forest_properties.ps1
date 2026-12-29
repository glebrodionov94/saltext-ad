Import-Module ActiveDirectory
$conn = @{Server=$s.forest_name}
if (Has 'credential') { $conn.Credential = Credential $s.credential }
$forest = Get-ADForest @conn -Identity $s.forest_name
if ($forest.Name -ne $s.forest_name) { throw 'Forest mismatch' }
$nc = (Get-ADRootDSE @conn).configurationNamingContext
$expected = 'CN=Configuration,DC=' + ($forest.Name -replace '\.', ',DC=')
if ($nc -isnot [string] -or $nc -ne $expected) { throw 'Unexpected configuration partition' }
$object = @{Identity="CN=Directory Service,CN=Windows NT,CN=Services,$nc"; Partition=$nc}
$directory = Get-ADObject @conn @object -Properties tombstoneLifetime
if (!$directory) { throw 'Directory Service object unavailable' }
$current = @{forest_name=$forest.Name; tombstone_lifetime=$directory.tombstoneLifetime}
$changes = @{}
$update = @{}
$mapping = @{user_principal_name_suffix='UPNSuffixes'; service_principal_name_suffix='SPNSuffixes'}
foreach ($key in $mapping.Keys) {
    $field = $mapping[$key]
    $old = @($forest.$field | Where-Object { $null -ne $_ })
    $current[$key] = $old
    if ($ensure -ne 'present') { continue }
    if (Has $key) {
        $new = [string[]]$s.$key
        if ($old.Count -eq $new.Count -and !@($old | Where-Object { $_ -notin $new }).Count) {
            continue
        }
        $update[$field] = $null
        if ($new.Count) { $update[$field] = @{Replace=$new} }
    } else {
        $add = @($s."${key}_to_add" | Where-Object { $_ -and $_ -notin $old })
        $remove = @($old | Where-Object { $_ -in $s."${key}_to_remove" })
        if (!$add.Count -and !$remove.Count) { continue }
        $delta = @{}
        if ($add.Count) { $delta.Add = [string[]]$add }
        if ($remove.Count) { $delta.Remove = [string[]]$remove }
        $update[$field] = $delta
        $new = @($old | Where-Object { $_ -notin $remove }) + $add
    }
    $changes[$key] = @{old=$old; new=$new}
}
if ($ensure -eq 'present' -and (Has 'tombstone_lifetime') -and
    $current.tombstone_lifetime -ne $s.tombstone_lifetime) {
    $changes.tombstone_lifetime = @{old=$current.tombstone_lifetime; new=$s.tombstone_lifetime}
}
if ($apply -and $update.Count) {
    $null = Set-ADForest @conn @update -Identity $s.forest_name -Confirm:$false
}
if ($apply -and $changes.tombstone_lifetime) {
    $null = Set-ADObject @conn @object -Replace @{tombstoneLifetime=[int]$s.tombstone_lifetime} -Confirm:$false
}
@{current=$current; changes=$changes}
