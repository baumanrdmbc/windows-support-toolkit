# Test trust is scoped to this disposable GitHub-hosted Windows runner.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Run these certificate trust tests on the disposable GitHub-hosted runner.'
}
$tool = Join-Path (Split-Path $PSScriptRoot -Parent) 'Test-AppConnection.ps1'
$dir = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString())
[void](New-Item -ItemType Directory $dir)
$cert = Join-Path $dir 'cert.pem'
$key = Join-Path $dir 'key.pem'
$der = Join-Path $dir 'cert.cer'
$portFile = Join-Path $dir 'port.json'
$proc = $null
$trusted = $null
function Assert-Equal($actual, $expected, $label) {
    if ($actual -ne $expected) { throw "$label - expected [$expected], got [$actual]" }
    Write-Host "PASS $label"
}
try {
    & openssl req -x509 -newkey rsa:2048 -nodes -keyout $key -out $cert -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' -addext 'extendedKeyUsage=serverAuth'
    if ($LASTEXITCODE -ne 0) { throw 'Certificate generation failed.' }
    & openssl x509 -in $cert -outform DER -out $der
    if ($LASTEXITCODE -ne 0) { throw 'Certificate conversion failed.' }
    $fixture = Join-Path $PSScriptRoot 'https_fixture.py'
    $proc = Start-Process -FilePath 'python' -ArgumentList ('"{0}" "{1}" "{2}" "{3}"' -f $fixture,$cert,$key,$portFile) -PassThru
    foreach ($n in 1..100) {
        if (Test-Path $portFile) { break }
        if ($proc.HasExited) { throw 'Fixture exited early.' }
        Start-Sleep -Milliseconds 100
    }
    $port = (Get-Content $portFile -Raw | ConvertFrom-Json).port
    $before = & $tool localhost -Port $port -AsObject
    Assert-Equal $before.TLS 'Failed' 'untrusted TLS certificate'
    Assert-Equal $before.HTTP 'Untried' 'HTTP skipped after TLS failure'
    # Use the hosted runner machine store so importing a root needs no user trust dialog.
    $trusted = Import-Certificate -FilePath $der -CertStoreLocation Cert:\LocalMachine\Root
    foreach ($case in @(@('/',200),@('/staff',403),@('/moved',302),@('/down',503))) {
        $report = & $tool localhost -Port $port -Path $case[0] -AsObject
        Assert-Equal $report.StatusCode $case[1] "HEAD $($case[0]) status (detail: $($report.Detail))"
        Assert-Equal $report.TCP 'OK' "TCP reached endpoint for $($case[0])"
    }
    $ticket = & $tool localhost -Port $port -Path '/staff'
    Assert-Equal ($ticket -match 'denied this request') $true '403 ticket points to access investigation'
    $mismatch = & $tool 127.0.0.1 -Port $port -AsObject
    Assert-Equal $mismatch.TLS 'Failed' 'valid trust with mismatched hostname'
    $bad = & $tool localhost -Port $port -Path '/malformed' -AsObject
    Assert-Equal $bad.HTTP 'Failed' 'malformed status line'
    Stop-Process -Id $proc.Id
    $proc.WaitForExit()
    $closed = & $tool 127.0.0.1 -Port $port -AsObject
    Assert-Equal $closed.TCP 'Failed' 'closed TCP port'
    Assert-Equal $closed.TLS 'Untried' 'TLS skipped after TCP failure'
    $unresolved = & $tool 'does-not-exist.invalid' -Port $port -AsObject
    Assert-Equal $unresolved.NameResolution 'Failed' 'unresolvable hostname'
    Assert-Equal $unresolved.TCP 'Untried' 'TCP skipped after name resolution failure'
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id }
    if ($trusted) { Remove-Item "Cert:\LocalMachine\Root\$($trusted.Thumbprint)" }
    Remove-Item $dir -Recurse -Force
}
