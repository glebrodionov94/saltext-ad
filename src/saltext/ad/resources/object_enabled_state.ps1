Import-Module ActiveDirectory
$conn = @{}
if (Has 'domain_controller') { $conn.Server = $s.domain_controller }
if (Has 'credential') { $conn.Credential = Credential $s.credential }
$current = $null
$changes = @{}
try {
    $computer = Get-ADComputer @conn -Identity $s.identity -Properties Enabled
} catch {
    if ($_.Exception.GetType().FullName -ne 'Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException') { throw }
    $computer = $null
}
if ($computer) {
    if ($computer.Enabled -isnot [bool] -or !$computer.ObjectGUID) { throw 'Incomplete computer' }
    $current = @{identity=$s.identity; object_class='Computer'; enabled=$computer.Enabled}
    if (Has 'domain_controller') { $current.domain_controller = $s.domain_controller }
    if ($ensure -eq 'present' -and $computer.Enabled -ne $s.enabled) {
        $changes.enabled = @{old=$computer.Enabled; new=$s.enabled}
        if ($apply) {
            $null = Set-ADComputer @conn -Identity $computer.ObjectGUID -Enabled $s.enabled
        }
    }
} elseif ($ensure -ne 'get') { throw 'Missing computer' }
@{current=$current; changes=$changes}