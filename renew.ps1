#Requires -Version 7.2
<#
.SYNOPSIS
  Renews the certificates listed in sites.json when they are due and writes each signed chain to <name>/fullchain.pem.

.DESCRIPTION
  Runs in GitHub Actions (.github/workflows/renew.yml). Private keys are never here: each certificate is issued for
  <name>/request.csr, which the server that uses the certificate made itself; that server downloads fullchain.pem and only
  uses it if it matches its own key.
  The name is proven to Let's Encrypt with a temporary DNS record through Cloudflare. The Cloudflare token (secret
  CLOUDFLARE_DNS_TOKEN) may only edit DNS records of the listed zones; the zone is given by its id (posh-acme-plugins).
  A certificate is renewed when none is published yet, when the request has a new key, or when it ends within renewDays.
  Environment: CF_DNS_TOKEN (required), STAGING=true (test against Let's Encrypt staging, nothing written), FORCE=true.
#>
$ErrorActionPreference = 'Stop'
$staging = $env:STAGING -eq 'true'
$force = $env:FORCE -eq 'true'
if (-not $env:CF_DNS_TOKEN) { throw 'The CLOUDFLARE_DNS_TOKEN secret is not set.' }

$work = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$env:POSHACME_HOME = Join-Path $work 'posh-acme'
$env:POSHACME_PLUGINS = Join-Path $PSScriptRoot 'posh-acme-plugins'
New-Item -ItemType Directory -Force -Path $env:POSHACME_HOME | Out-Null
Import-Module Posh-ACME -ErrorAction Stop
Set-PAServer -DirectoryUrl $(if ($staging) { 'LE_STAGE' } else { 'LE_PROD' })
$token = ConvertTo-SecureString $env:CF_DNS_TOKEN -AsPlainText -Force

function Read-PemLeaf([string]$pem) {
    $m = [regex]::Match($pem, '-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----')
    if (-not $m.Success) { return $null }
    [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', '')))
}
function Get-KeyId($publicKey) { [Convert]::ToBase64String($publicKey.ExportSubjectPublicKeyInfo()) }

# Monday of this week (UTC): status.json changes at least weekly, so the repository never looks inactive to GitHub
# (scheduled workflows of inactive public repositories are switched off after 60 days).
$today = (Get-Date).ToUniversalTime().Date
$week = $today.AddDays(-((([int]$today.DayOfWeek) + 6) % 7)).ToString('yyyy-MM-dd')
$utf8 = [Text.UTF8Encoding]::new($false)
$failed = 0

foreach ($site in @(Get-Content (Join-Path $PSScriptRoot 'sites.json') -Raw | ConvertFrom-Json)) {
    $dir = Join-Path $PSScriptRoot $site.name
    $csrPath = Join-Path $dir 'request.csr'
    $pemPath = Join-Path $dir 'fullchain.pem'
    try {
        $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::LoadSigningRequestPem(
            (Get-Content $csrPath -Raw), [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.X509Certificates.CertificateRequestLoadOptions]::Default,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $csrKey = Get-KeyId $csr.PublicKey
        $leaf = if (Test-Path $pemPath) { Read-PemLeaf (Get-Content $pemPath -Raw) } else { $null }
        $now = (Get-Date).ToUniversalTime()
        $reason = if ($force) { 'renewal forced' }
            elseif (-not $leaf) { 'no certificate published yet' }
            elseif ((Get-KeyId $leaf.PublicKey) -ne $csrKey) { 'the certificate request has a new key' }
            elseif ($leaf.NotAfter.ToUniversalTime() -lt $now.AddDays([int]$site.renewDays)) { "it ends on $($leaf.NotAfter.ToString('yyyy-MM-dd'))" }
            else { $null }

        if ($reason) {
            "$($site.name): renewing - $reason$(if ($staging) { ' (STAGING test, nothing is published)' })"
            if (-not (Get-PAAccount)) { New-PAAccount -AcceptTOS | Out-Null }
            $order = New-PACertificate -CSRPath $csrPath -Plugin CloudflareDnsOnly `
                -PluginArgs @{ CFDnsToken = $token; CFZoneId = [string]$site.zoneId } -Force -Verbose:$false
            if (-not $order -or -not $order.FullChainFile) { throw "Let's Encrypt did not return a certificate" }
            $chain = (Get-Content $order.FullChainFile -Raw).Trim() -replace "`r`n", "`n"
            $new = Read-PemLeaf $chain
            if ((Get-KeyId $new.PublicKey) -ne $csrKey) { throw 'The signed certificate does not match the request' }
            "$($site.name): signed by $($new.Issuer), valid $($new.NotBefore.ToString('yyyy-MM-dd')) to $($new.NotAfter.ToString('yyyy-MM-dd'))"
            if (-not $staging) { [IO.File]::WriteAllText($pemPath, $chain + "`n", $utf8); $leaf = $new }
        } else {
            "$($site.name): good until $($leaf.NotAfter.ToString('yyyy-MM-dd')) - nothing to do"
        }

        if (-not $staging) {
            $status = [ordered]@{
                name = $site.name
                issuer = $leaf.Issuer
                validUntil = $leaf.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd')
                checkedWeekOf = $week
            } | ConvertTo-Json
            [IO.File]::WriteAllText((Join-Path $dir 'status.json'), $status + "`n", $utf8)
        }
    } catch {
        "$($site.name): FAILED - $($_.Exception.Message)"
        $failed++
    }
}
if ($failed -gt 0) { throw "$failed certificate(s) could not be renewed - see above" }
