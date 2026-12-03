#requires -Version 5.1
<#
.SYNOPSIS
Diagnose one HTTPS endpoint and summarize the evidence for a support ticket.
.EXAMPLE
.\Test-AppConnection.ps1 -ComputerName portal.example.com
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateScript({ [Uri]::CheckHostName($_) -ne [UriHostNameType]::Unknown -and $_ -match '^[a-zA-Z0-9.:-]+$' })]
    [string]$ComputerName,
    [ValidateRange(1, 65535)][int]$Port = 443,
    [ValidatePattern('^/[!-~]*$')][string]$Path = '/',
    [ValidateRange(100, 30000)][int]$TimeoutMs = 5000,
    [switch]$AsObject
)
$ErrorActionPreference = 'Stop'
$authority = if ($ComputerName.Contains(':')) { "[$ComputerName]" } else { $ComputerName }
if ($Port -ne 443) { $authority += ":$Port" }
$result = [ordered]@{
    Endpoint = "https://$authority$Path"
    CheckedUtc = [DateTime]::UtcNow.ToString('o')
    NameResolution = 'Untried'
    Addresses = @()
    ConnectedAddress = $null
    TCP = 'Untried'
    TLS = 'Untried'
    HTTP = 'Untried'
    StatusCode = $null
    Finding = ''
    NextStep = ''
    Detail = ''
}
$client = $null
$tls = $null
$stage = 'NameResolution'
try {
    # The system resolver also supports hosts-file entries and IP literals.
    $lookup = [Net.Dns]::GetHostAddressesAsync($ComputerName)
    if (-not $lookup.Wait($TimeoutMs)) { throw 'System name resolution timed out.' }
    $addresses = @($lookup.GetAwaiter().GetResult())
    if ($addresses.Count -eq 0) { throw 'The system resolver returned no addresses.' }
    $result.Addresses = @($addresses | ForEach-Object { $_.IPAddressToString })
    $result.NameResolution = 'OK'

    $stage = 'TCP'
    $errorsByAddress = @()
    foreach ($ip in $addresses) {
        $attempt = [Net.Sockets.TcpClient]::new($ip.AddressFamily)
        try {
            if (-not $attempt.ConnectAsync($ip, $Port).Wait($TimeoutMs)) { throw 'Connection timed out.' }
            $client = $attempt
            $result.ConnectedAddress = $ip.IPAddressToString
            break
        } catch {
            $attempt.Dispose()
            $errorsByAddress += "$ip - $($_.Exception.GetBaseException().Message)"
        }
    }
    if ($null -eq $client) { throw ($errorsByAddress -join '; ') }
    $result.TCP = 'OK'

    $stage = 'TLS'
    $tls = [Net.Security.SslStream]::new($client.GetStream(), $false)
    if (-not $tls.AuthenticateAsClientAsync($ComputerName).Wait($TimeoutMs)) {
        throw 'TLS handshake timed out.'
    }
    $result.TLS = "OK ($($tls.SslProtocol))"

    $stage = 'HTTP'
    $request = "HEAD $Path HTTP/1.1`r`nHost: $authority`r`nConnection: close`r`nUser-Agent: Windows-Support-Toolkit/1`r`n`r`n"
    $bytes = [Text.Encoding]::ASCII.GetBytes($request)
    $tls.WriteTimeout = $TimeoutMs
    $tls.Write($bytes, 0, $bytes.Length)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $line = [Text.StringBuilder]::new()
    while ($line.Length -lt 2048) {
        $remaining = $TimeoutMs - $clock.ElapsedMilliseconds
        if ($remaining -le 0) { throw 'HTTP status line timed out.' }
        $tls.ReadTimeout = [int]$remaining
        $byte = $tls.ReadByte()
        if ($byte -eq -1) { throw 'Server closed before completing the HTTP status line.' }
        if ($byte -eq 10) { break }
        [void]$line.Append([char]$byte)
    }
    if ($line.Length -ge 2048 -or $line.ToString().TrimEnd() -notmatch '^HTTP/1\.[01] ([1-5][0-9]{2})(?: |$)') {
        throw 'Invalid or oversized HTTP status line.'
    }
    $code = [int]$Matches[1]
    $result.StatusCode = $code
    $result.HTTP = "Received $code"
    $result.Finding = "The endpoint responded to an anonymous HEAD request with HTTP $code."
    $result.NextStep = switch ($code) {
        401 { 'Check the expected sign-in method and compare with the affected user in a browser.' }
        403 { 'A web server or intermediary denied this request. Compare the user session and access policy.' }
        405 { 'The endpoint rejects HEAD. Verify the same path using the supported method in the browser.' }
        407 { 'Check the required proxy authentication and the browser proxy configuration.' }
        { $_ -ge 500 } { 'Escalate the status, endpoint and UTC time to the application or gateway owner.' }
        { $_ -ge 300 -and $_ -lt 400 } { 'Inspect the redirect destination in a browser. This probe stops at the first response.' }
        default { 'Compare this direct request with the affected browser session and its proxy settings.' }
    }
} catch {
    $result[$stage] = 'Failed'
    $result.Detail = $_.Exception.GetBaseException().Message
    $result.Finding = "The direct connection test stopped at $stage."
    $result.NextStep = switch ($stage) {
        'NameResolution' { 'Check the hostname, DNS configuration and whether the corporate VPN is required.' }
        'TCP' { 'Verify the expected port, listener, route and firewall from the affected network.' }
        'TLS' { 'Check the hostname, certificate trust chain, system clock and TLS policy.' }
        'HTTP' { 'TLS succeeded. Check whether the service supports HTTP/1.1 HEAD and inspect its logs.' }
    }
} finally {
    if ($null -ne $tls) { $tls.Dispose() }
    if ($null -ne $client) { $client.Dispose() }
}
if ($AsObject) { return [pscustomobject]$result }
@(
    "Endpoint: $($result.Endpoint)"
    "UTC: $($result.CheckedUtc)"
    "Name resolution: $($result.NameResolution)  $($result.Addresses -join ', ')"
    "TCP: $($result.TCP)  $($result.ConnectedAddress)"
    "TLS: $($result.TLS)"
    "HTTP: $($result.HTTP)"
    "Finding: $($result.Finding)"
    "Next step: $($result.NextStep)"
    if ($result.Detail) { "Detail: $($result.Detail)" }
) -join [Environment]::NewLine
