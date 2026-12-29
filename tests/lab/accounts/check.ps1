# Disposable DC01 only. Place the five companion SLS files in C:\SaltLab\sls.
# Set PYTHONPATH to the wheel under test. Stop on uncertainty; never retry a write.
$ErrorActionPreference = 'Stop'
$sc = 'C:\SaltLab\runtime\Salt Project\Salt\salt-call.exe'
if ($env:COMPUTERNAME -ne 'DC01' -or (Get-ADDomain).DNSRoot -ne 'saltlab.test') { throw 'Wrong lab' }
function Observe {
    $filter = '(|(name=sfxpc02)(name=sfxmsa02)(servicePrincipalName=HTTP/sfxpc02.saltlab.test)(sAMAccountName=sfxpc02$)(sAMAccountName=sfxmsa02$))'
    $rows = @(Get-ADObject -Server dc01.saltlab.test -LDAPFilter $filter -Properties uSNChanged,description,userAccountControl,servicePrincipalName | Sort-Object Name | ForEach-Object {
        "$($_.ObjectGUID):$($_.uSNChanged):$($_.description):$($_.userAccountControl):$($_.servicePrincipalName)"
    })
    return ($rows -join ',')
}
function Check-State($stage, $phase) {
    $extra = @()
    if ($phase -eq 'preview') { $extra = @('test=True') }
    $raw = & $sc --local -c C:\SaltLab\conf --out=json --retcode-passthrough state.apply $stage @extra
    if ($LASTEXITCODE -ne 0) { throw "$stage $phase failed: inspect AD before retry" }
    $states = @(($raw | ConvertFrom-Json).local.psobject.Properties.Value)
    if ($states.Count -ne 2) { throw 'Wrong state count' }
    foreach ($s in $states) {
        if ($phase -eq 'preview') {
            if ($null -ne $s.result) { throw 'Expected preview' }
        } elseif ($s.result -isnot [bool] -or !$s.result) { throw 'Apply failed' }
        if ($null -eq $s.changes -or (($phase -eq 'repeat') -ne (@($s.changes.psobject.Properties).Count -eq 0))) { throw "Unexpected changes: $stage $phase" }
    }
}
if (Observe) { throw 'Fixture name or SPN in use' }
$ids = $null
foreach ($stage in 'acct02','enable02','change02','disable02','drop02') {
    $before = Observe
    Check-State $stage preview
    if ($before -cne (Observe)) { throw 'Preview changed AD' }
    Check-State $stage apply
    $after = Observe
    if ($after -ceq $before) { throw 'No AD change' }
    if ($stage -eq 'drop02') {
        if ($after) { throw 'Incomplete cleanup' }
    } else {
        $pc = Get-ADComputer sfxpc02 -Properties Description,ServicePrincipalName
        $msa = Get-ADServiceAccount sfxmsa02 -Properties Description
        $current = "$($pc.ObjectGUID):$($msa.ObjectGUID)"
        if ($ids -and $current -ne $ids) { throw 'Fixture replaced' }
        $ids = $current
        $on = $stage -in 'enable02','change02'
        $label = if ($stage -in 'change02','disable02') { 'Updated' } else { 'Fixture' }
        if ($pc.Enabled -ne $on -or ($pc.ServicePrincipalName -contains 'HTTP/sfxpc02.saltlab.test') -ne $on) { throw 'Enabled/SPN mismatch' }
        if ($pc.Description -ne "$label PC" -or $msa.Description -ne "$label MSA" -or $msa.ObjectClass -ne 'msDS-ManagedServiceAccount') { throw 'Account mismatch' }
    }
    Check-State $stage repeat
    if ($after -cne (Observe)) { throw 'Repeat changed AD' }
    "$stage OK"
}
