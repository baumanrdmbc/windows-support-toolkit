# Windows Support Toolkit

**Ticket:** “The internet works, but I can't open the company portal.”

Use `Test-AppConnection.ps1` from the affected Windows workstation to check one HTTPS endpoint in order: system name resolution, TCP, TLS certificate validation, and an anonymous HTTP/1.1 HEAD request. The ticket summary identifies the last successful step, the first failure, and a suggested next check.

## First run

Open PowerShell in the cloned repo. Substitute a hostname you normally use. This example checks GitHub's public HTTPS endpoint.

```powershell
.\Test-AppConnection.ps1 -ComputerName github.com
```

For a specific application path and port:

```powershell
.\Test-AppConnection.ps1 -ComputerName portal.example.com -Port 8443 -Path /staff
```

Runs on Windows PowerShell 5.1 and PowerShell 7 without installing modules or using an administrator account. It makes a direct connection, uses the OS trust settings and stops at the first HTTP response. It sends no sign-in credentials. The timeout defaults to five seconds per resolution, connection attempt, handshake or HTTP response line. A machine with several resolved addresses can take longer.

## How to read the ticket

| First result of interest | What it establishes | Next check |
|---|---|---|
| Name resolution failed | The Windows system resolver supplied no usable address | Check spelling, VPN and configured DNS. Later stages are untried. |
| TCP failed | The tested addresses did not accept a connection on the selected port | Check listener, route and firewall. A timeout alone cannot locate the fault. |
| TLS failed after TCP succeeded | A connection opened, but a trusted TLS session could not be established | Check certificate name, trust chain, time and TLS policy. |
| HTTP 403 | A web server or intermediary denied this anonymous request | Compare browser identity, access policy and logs at the ticket's UTC timestamp. |
| HTTP 200 | The endpoint answered HEAD on this path | If the user still has trouble, test the signed-in workflow in the affected browser. |

A browser may use a proxy, single sign-on, client certificates, redirects, a different HTTP method or another resolved address. Record those differences in the escalation. Name resolution can come from a hosts file or an IP literal.

## Share a summary

The default output is plain text. Use `-AsObject` for structured results. To keep a report locally:

```powershell
New-Item -ItemType Directory -Path reports -Force | Out-Null
.\Test-AppConnection.ps1 github.com -AsObject | ConvertTo-Json | Set-Content reports\portal.local.json
```

Review the hostname, path, addresses and error details before sharing a ticket. Use a path without tokens or sensitive query parameters.

## Cases and verification

- [Docker ran, but the build could not pull its base image](cases/docker-credential-helper.md) documents a real support investigation and the observed result.
- [Windows test runs](https://github.com/baumanrdmbc/windows-support-toolkit/actions/workflows/windows.yml) exercise a local HTTPS fixture in both PowerShell editions. Cases cover DNS failure, closed ports, certificate trust and name mismatch, 200, 302, 403, 503 and malformed HTTP. A throwaway certificate is trusted only for the fixture on the disposable CI runner.
