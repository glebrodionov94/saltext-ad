$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function Has([string]$key) { return $null -ne $s.PSObject.Properties[$key] }
function Secure([string]$value) {
    if ([string]::IsNullOrEmpty($value)) { throw 'Empty secret' }
    ConvertTo-SecureString -String $value -AsPlainText -Force
}
function Credential($value) {
    if (-not $value.username -or -not $value.password) { throw 'Invalid credential' }
    [PSCredential]::new($value.username, (Secure $value.password))
}
try {
    $request = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
    $s = $request.settings
    $ensure = $request.ensure
    $apply = $request.apply
    if ($apply -isnot [bool] -or $ensure -notin @('get','present','absent')) { throw 'Invalid request' }
    $response = & 'RESOURCE_FILE'
    if ($response -isnot [System.Collections.IDictionary]) { throw 'Unexpected output' }
    [Console]::Out.Write((ConvertTo-Json -InputObject $response -Compress -Depth 30))
} catch {
    exit 1
}
