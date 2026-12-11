# Posh-ACME DNS plugin for a Cloudflare API token that may only edit the DNS records of one zone.
# The stock Cloudflare plugin first looks the zone up by name, which needs "Zone Read"; a member with only a DNS role
# cannot give a token that permission. Here the zone is given by its id, so "DNS Edit" on that one zone is enough.
# Loaded by Renew-PromachosConsoleCert.ps1 through $env:POSHACME_PLUGINS (this folder).

function Get-CurrentPluginType { 'dns-01' }

function Add-DnsTxt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string]$RecordName,
        [Parameter(Mandatory, Position = 1)]
        [string]$TxtValue,
        [Parameter(Mandatory)]
        [securestring]$CFDnsToken,
        [Parameter(Mandatory)]
        [string]$CFZoneId,
        [Parameter(ValueFromRemainingArguments)]
        $ExtraParams
    )
    $headers = Get-CFDnsOnlyHeader $CFDnsToken
    $root = "https://api.cloudflare.com/client/v4/zones/$CFZoneId/dns_records"
    $content = ConvertTo-CFDnsOnlyContent $TxtValue
    if (@(Find-CFDnsOnlyTxt $root $headers $RecordName $content).Count -gt 0) {
        Write-Debug "TXT $RecordName already present"
        return
    }
    $body = @{ type = 'TXT'; name = $RecordName; content = $content } | ConvertTo-Json
    Invoke-RestMethod -Method Post -Uri $root -Headers $headers -Body $body -ContentType 'application/json' -ErrorAction Stop | Out-Null
    Write-Verbose "Added TXT $RecordName"
}

function Remove-DnsTxt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string]$RecordName,
        [Parameter(Mandatory, Position = 1)]
        [string]$TxtValue,
        [Parameter(Mandatory)]
        [securestring]$CFDnsToken,
        [Parameter(Mandatory)]
        [string]$CFZoneId,
        [Parameter(ValueFromRemainingArguments)]
        $ExtraParams
    )
    $headers = Get-CFDnsOnlyHeader $CFDnsToken
    $root = "https://api.cloudflare.com/client/v4/zones/$CFZoneId/dns_records"
    $content = ConvertTo-CFDnsOnlyContent $TxtValue
    foreach ($rec in @(Find-CFDnsOnlyTxt $root $headers $RecordName $content)) {
        Invoke-RestMethod -Method Delete -Uri "$root/$($rec.id)" -Headers $headers -ErrorAction Stop | Out-Null
        Write-Verbose "Removed TXT $RecordName"
    }
}

function Save-DnsTxt {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromRemainingArguments)]
        $ExtraParams
    )
    # Nothing to commit: Cloudflare applies each change at once.
}

function Get-CFDnsOnlyHeader([securestring]$Token) {
    @{ Authorization = 'Bearer ' + [pscredential]::new('a', $Token).GetNetworkCredential().Password }
}

function ConvertTo-CFDnsOnlyContent([string]$Value) {
    # Cloudflare expects TXT content in double quotes.
    if ($Value -match '^".*"$') { $Value } else { '"' + $Value + '"' }
}

function Find-CFDnsOnlyTxt([string]$Root, [hashtable]$Headers, [string]$RecordName, [string]$Content) {
    $plain = $Content.Trim('"')
    $r = Invoke-RestMethod -Uri ("$Root" + '?type=TXT&per_page=100&name=' + [uri]::EscapeDataString($RecordName)) -Headers $Headers -ErrorAction Stop
    @($r.result | Where-Object { $_.content -eq $Content -or $_.content -eq $plain })
}
