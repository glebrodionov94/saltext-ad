Import-Module ActiveDirectory
$cred = Credential $s.enterprise_administrator_credential
$forest = Get-ADForest -Server $s.forest_fqdn -Credential $cred
if (!$forest.DomainNamingMaster -or $forest.RootDomain -ne $s.forest_fqdn) {
    throw 'Forest identity mismatch'
}
$params = @{Server=$forest.DomainNamingMaster; Identity=$s.feature_name; Credential=$cred}
$feature = Get-ADOptionalFeature @params
if (!$feature -or $null -eq $feature.EnabledScopes) { throw 'Feature scopes unavailable' }
$current = @{
    forest_fqdn=$s.forest_fqdn
    feature_name=$s.feature_name
    enabled=($feature.EnabledScopes.Count -gt 0)
}
$changes = @{}
if ($ensure -eq 'present' -and !$current.enabled) {
    if (!$s.allow_enable) { throw 'Feature activation requires explicit approval' }
    # AD can return a null requirement, but a missing property is not evidence of that.
    foreach ($key in 'RequiredForestMode','RequiredDomainMode') {
        $exists = if ($feature -is [hashtable]) { $feature.ContainsKey($key) } else {
            $null -ne $feature.PSObject.Properties[$key]
        }
        if (!$exists) { throw 'Feature requirements unavailable' }
    }
    $domain = Get-ADDomain -Server $forest.RootDomain -Credential $cred
    if ($null -eq $domain.DomainMode -or $null -eq $forest.ForestMode -or
        [int]$domain.DomainMode -lt 0 -or [int]$forest.ForestMode -lt 0 -or
        [int]$forest.ForestMode -lt [int]$feature.RequiredForestMode -or
        [int]$domain.DomainMode -lt [int]$feature.RequiredDomainMode) {
        throw 'Functional level requirement not met'
    }
    $changes.enabled = @{old=$false; new=$true}
    if ($apply) {
        $null = Enable-ADOptionalFeature @params -Scope ForestOrConfigurationSet `
            -Target $forest.RootDomain -Confirm:$false
    }
}
@{current=$current; changes=$changes}
