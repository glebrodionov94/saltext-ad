Import-Module ActiveDirectory
function Open-TrustPair($kind) {
    $contextType = if ($kind -eq 'External') { 'Domain' } else { 'Forest' }
    $credential = Credential $s.target_credential
    $local = [System.DirectoryServices.ActiveDirectory.DirectoryContext]::new(
        $contextType, $s.source_domain_name)
    $remote = [System.DirectoryServices.ActiveDirectory.DirectoryContext]::new(
        $contextType, $s.target_domain_name, $credential.UserName, $credential.GetNetworkCredential().Password)
    if ($contextType -eq 'Domain') {
        $source = [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($local)
        $target = [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($remote)
    } else {
        $source = [System.DirectoryServices.ActiveDirectory.Forest]::GetForest($local)
        $target = [System.DirectoryServices.ActiveDirectory.Forest]::GetForest($remote)
    }
    if ($source.Name -ne $s.source_domain_name -or $target.Name -ne $s.target_domain_name) {
        throw 'Unexpected trust endpoints'
    }
    $source, $target
}

function Read-TrustSide($server, $partner, $auth) {
    $domain = Get-ADDomain -Server $server @auth
    if ($domain.DNSRoot -ne $server) { throw 'Unexpected trust domain' }
    $rows = @(Get-ADTrust -Server $server -Filter * @auth | Where-Object {
        if ($null -ne $_ -and !$_.Target) { throw 'Trust target unavailable' }
        $_.Target -eq $partner
    })
    if ($rows.Count -gt 1) { throw 'Ambiguous trust' }
    if ($s.trust_type -eq 'Forest' -and $ensure -ne 'get' -and $domain.Forest -ne $server) {
        throw 'Forest trust requires forest roots'
    }
    if (!$rows.Count) { return $null }
    $trust = $rows[0]
    if ($trust.Source -and [string]$trust.Source -notin @($server, $domain.DistinguishedName)) {
        throw 'Unexpected trust source'
    }
    $direction = [string]$trust.Direction
    if ($trust.IntraForest -isnot [bool] -or $trust.IntraForest -or
        [string]$trust.TrustType -ne 'Uplevel' -or $trust.ForestTransitive -isnot [bool] -or
        $direction -notin @('Inbound','Outbound','Bidirectional')) {
        throw 'Unsupported trust'
    }
    $kind = if ($trust.ForestTransitive) { 'Forest' } else { 'External' }
    if ($kind -eq 'Forest' -and $domain.Forest -ne $server) { throw 'Expected forest root' }
    if ($direction -eq 'Bidirectional') { $direction = 'Bidirectional' }
    @{
        source_domain_name=$server; target_domain_name=$partner
        trust_type=$kind; trust_direction=$direction
    }
}

$current = Read-TrustSide $s.source_domain_name $s.target_domain_name @{}
$changes = @{}
if ($ensure -ne 'get' -or (Has 'target_credential')) {
    $auth = @{Credential=(Credential $s.target_credential)}
    $peer = Read-TrustSide $s.target_domain_name $s.source_domain_name $auth
    $inverse = @{Inbound='Outbound'; Outbound='Inbound'; Bidirectional='Bidirectional'}
    if ($current.trust_type -ne $peer.trust_type -or
        ($current -and $inverse[$current.trust_direction] -ne $peer.trust_direction)) {
        throw 'Trust sides disagree'
    }
}
if ($ensure -eq 'absent' -and $current) {
    if ($current.trust_type -ne $s.trust_type) { throw 'Deletion type mismatch' }
    $changes.ensure = @{old='present'; new='absent'}
} elseif ($ensure -eq 'present') {
    if (!$current) { $changes.ensure = @{old='absent'; new='present'} }
    foreach ($key in 'trust_type','trust_direction') {
        if ($current.$key -ne $s.$key) { $changes[$key] = @{old=$current.$key; new=$s.$key} }
    }
    if ($current -and $changes.trust_type -and !$s.allow_trust_recreation) {
        throw 'Trust recreation requires explicit approval'
    }
}
if ($apply -and $changes.Count) {
    $src, $dst = Open-TrustPair $s.trust_type
    if ($ensure -eq 'absent') {
        $null = $src.DeleteTrustRelationship($dst)
    } elseif (!$current -or $changes.trust_type) {
        if ($current) {
            $oldSrc, $oldDst = Open-TrustPair $current.trust_type
            $null = $oldSrc.DeleteTrustRelationship($oldDst)
        }
        $null = $src.CreateTrustRelationship($dst, $s.trust_direction)
    } else {
        $null = $src.UpdateTrustRelationship($dst, $s.trust_direction)
    }
}
@{current=$current; changes=$changes}
