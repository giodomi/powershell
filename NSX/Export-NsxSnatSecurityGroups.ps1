<#
.SYNOPSIS
    Export  SNAT IP -> SNAT rule -> Segment -> Security Groups  from NSX to Excel.

.DESCRIPTION
      1. Reads the SNAT rules on every Tier-0 and Tier-1 gateway (USER + DEFAULT sections):
         rule name + translated IP.
      2. Strips the "nat-" prefix from the rule name:   nat-ui-qgp-t-0  ->  ui-qgp-t-0
      3. Finds every segment whose name ends with that:  seg-0cp-test-ui-qgp-t-0, ...
         If more than one segment matches, EVERY segment is checked.
      4. For each segment with used (connected) ports, takes the FIRST used port and reads the
         groups with the NSX group-associations API:
             /policy/api/v1/infra/group-associations?intent_path=<segment path>
             /policy/api/v1/infra/group-associations?intent_path=<port path>
         (same lookup as the "Related Groups" of the port/segment, validated as method F).
      5. Exports one row per rule + segment:
             NAT IP | Rule Name | Security Groups (comma separated) | Segment | Port | VM ...
         IP columns are written as text so Excel (Italian locale) keeps 203.0.113.10 and
         doesn't turn it into 203011310. Rows are sorted by IP, octet by octet.

    Read-only: GET calls only, NSX "Auditor" role is enough.
    Windows PowerShell 5.1 and PowerShell 7+. Excel via the ImportExcel module (Excel not needed);
    if it can't be installed, CSV files are written instead.

.EXAMPLE
    .\Export-NsxSnatSecurityGroups.ps1 -NsxManager nsxmgr.domain.local

.EXAMPLE
    .\Export-NsxSnatSecurityGroups.ps1 -NsxManager nsxmgr.domain.local -Gateway T1-PROD -OutputPath C:\Temp\snat.xlsx
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $NsxManager,
    [pscredential] $Credential = (Get-Credential -Message "NSX credentials"),
    [string]   $OutputPath = (Join-Path (Get-Location) ("NSX_SNAT_SecurityGroups_{0:yyyyMMdd_HHmm}.xlsx" -f (Get-Date))),
    [string[]] $Action = @('SNAT'),            # SNAT, DNAT, REFLEXIVE ...
    [string[]] $Gateway,                       # limit to these gateway names/ids
    [string]   $NatPrefixRegex = '^nat[-_]',   # removed from the rule name to build the segment key
    [ValidateSet('EndsWith','Contains')]
    [string]   $SegmentMatch = 'EndsWith',
    [string]   $GroupSeparator = ', ',
    [string]   $ExcludeGroupRegex,             # e.g. '^(All|Any)' to drop broad groups
    [switch]   $SkipCertificateCheck = $true
)

$ErrorActionPreference = 'Stop'
$base = if ($NsxManager -match '^https?://') { $NsxManager.TrimEnd('/') } else { "https://$NsxManager" }

# ---------------------------------------------------------------------------
# REST helpers (PS 5.1 + 7)
# ---------------------------------------------------------------------------
$pair    = '{0}:{1}' -f $Credential.UserName, $Credential.GetNetworkCredential().Password
$headers = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair)); Accept = 'application/json' }
$irmExtra = @{}
if ($PSVersionTable.PSVersion.Major -ge 7) {
    if ($SkipCertificateCheck) { $irmExtra.SkipCertificateCheck = $true }
} else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if ($SkipCertificateCheck -and -not ('TrustAllCerts' -as [type])) {
        Add-Type @"
using System.Net; using System.Security.Cryptography.X509Certificates;
public class TrustAllCerts : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; }
}
"@
        [Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCerts
    }
}

function Invoke-Nsx([string]$Path, [hashtable]$Query = @{}) {
    $qs  = ($Query.GetEnumerator() | ForEach-Object { '{0}={1}' -f $_.Key, [uri]::EscapeDataString([string]$_.Value) }) -join '&'
    $uri = $base + $Path + $(if ($qs) { "?$qs" })
    try { Invoke-RestMethod -Uri $uri -Headers $headers -Method Get @irmExtra }
    catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -eq 404) { return $null }
        if ($code -in 401, 403) { throw "HTTP $code on $Path - check credentials / NSX role" }
        Write-Warning "GET $Path failed: $($_.Exception.Message)"; return $null
    }
}
function Get-NsxAll([string]$Path, [hashtable]$Query = @{}) {
    $q = $Query.Clone(); $seen = @{}
    while ($true) {
        $r = Invoke-Nsx $Path $q
        if (-not $r) { break }
        if ($r.results) { $r.results }
        if (-not $r.cursor -or $seen[$r.cursor]) { break }
        $seen[$r.cursor] = $true; $q.cursor = $r.cursor
    }
}

# ---------------------------------------------------------------------------
# IP helpers: clean text value + octet-by-octet sort key
# ---------------------------------------------------------------------------
function Format-Ip($value) {
    # NSX can return a single IP, CIDR, range or a comma separated list -> "a.b.c.d, e.f.g.h"
    if (-not $value) { return '' }
    (@($value) -join ',' -split '\s*,\s*' | Where-Object { $_ } | ForEach-Object { $_.Trim() }) -join ', '
}
function Get-IpSortKey([string]$ip) {
    $first = ($ip -split '[,/\- ]')[0]
    if ($first -match '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') {
        '{0:D3}.{1:D3}.{2:D3}.{3:D3}' -f [int]$Matches[1], [int]$Matches[2], [int]$Matches[3], [int]$Matches[4]
    } else { "zzz$ip" }
}

# ---------------------------------------------------------------------------
# 1. NAT rules
# ---------------------------------------------------------------------------
Write-Host "> Reading NAT rules ($($Action -join ', ')) ..." -ForegroundColor Cyan
$natRules = @(foreach ($kind in 'tier-0s', 'tier-1s') {
    foreach ($gw in Get-NsxAll "/policy/api/v1/infra/$kind") {
        $gwName = if ($gw.display_name) { $gw.display_name } else { $gw.id }
        if ($Gateway -and -not ($Gateway | Where-Object { $_ -in $gwName, $gw.id })) { continue }
        foreach ($section in 'USER', 'DEFAULT') {
            foreach ($r in Get-NsxAll "/policy/api/v1/infra/$kind/$($gw.id)/nat/$section/nat-rules") {
                if ($r.action -notin $Action) { continue }
                $natIp = if ($r.action -like '*DNAT') { $r.destination_network } else { $r.translated_network }
                [pscustomobject]@{
                    Gateway      = $gwName
                    GatewayType  = if ($kind -eq 'tier-0s') { 'Tier-0' } else { 'Tier-1' }
                    RuleName     = $r.display_name
                    Action       = $r.action
                    Enabled      = if ($null -eq $r.enabled) { $true } else { [bool]$r.enabled }
                    NatIP        = Format-Ip $natIp
                    Source       = Format-Ip $r.source_network
                    TranslatedIP = Format-Ip $r.translated_network
                }
            }
        }
    }
})
Write-Host "  $($natRules.Count) rules"

# ---------------------------------------------------------------------------
# 2. Segments + VM inventory
# ---------------------------------------------------------------------------
Write-Host "> Reading segments ..." -ForegroundColor Cyan
$segments = @(Get-NsxAll '/policy/api/v1/infra/segments')
foreach ($t1 in Get-NsxAll '/policy/api/v1/infra/tier-1s') { $segments += @(Get-NsxAll "/policy/api/v1/infra/tier-1s/$($t1.id)/segments") }
Write-Host "  $($segments.Count) segments"

Write-Host "> Reading VM inventory ..." -ForegroundColor Cyan
$vmName = @{}; foreach ($vm in Get-NsxAll '/api/v1/fabric/virtual-machines') { $vmName[$vm.external_id] = $vm.display_name }
$vifByAtt = @{}; foreach ($v in Get-NsxAll '/api/v1/fabric/vifs') { if ($v.lport_attachment_id) { $vifByAtt[$v.lport_attachment_id] = $v } }

# ---------------------------------------------------------------------------
# Group lookup = method F (group-associations), cached per path
# ---------------------------------------------------------------------------
$assocCache = @{}
function Get-GroupAssociations([string]$IntentPath) {
    if (-not $IntentPath) { return @() }
    if (-not $assocCache.ContainsKey($IntentPath)) {
        $assocCache[$IntentPath] = @(Get-NsxAll '/policy/api/v1/infra/group-associations' @{ intent_path = $IntentPath } | ForEach-Object {
            $gPath = if ($_.path) { $_.path } elseif ($_.target_id) { $_.target_id } else { $_.id }
            if ($_.target_display_name) { $_.target_display_name } elseif ($_.display_name) { $_.display_name } else { ($gPath -split '/')[-1] }
        } | Where-Object { $_ })
    }
    $assocCache[$IntentPath]
}

# ---------------------------------------------------------------------------
# 3. Correlate: rule -> every matching segment -> first used port -> groups
# ---------------------------------------------------------------------------
$mapping    = [System.Collections.Generic.List[object]]::new()
$notMatched = [System.Collections.Generic.List[object]]::new()

$i = 0
foreach ($rule in $natRules) {
    $i++
    Write-Progress -Activity 'Correlating NAT rules' -Status $rule.RuleName -PercentComplete (100 * $i / [math]::Max($natRules.Count, 1))

    $key  = ($rule.RuleName -replace $NatPrefixRegex, '').Trim()
    $segs = @(if ($key) { $segments | Where-Object {
        $n = if ($_.display_name) { $_.display_name } else { $_.id }
        if ($SegmentMatch -eq 'Contains') { $n -like "*$key*" } else { $n -eq $key -or $n -like "*-$key" -or $n -like "*_$key" }
    } })

    if ($segs.Count -eq 0) {
        $notMatched.Add([pscustomobject][ordered]@{ 'NAT IP' = $rule.NatIP; 'Rule Name' = $rule.RuleName; 'Gateway' = $rule.Gateway
            'Segment Key' = $key; 'Segment' = ''; 'Status' = 'NO_SEGMENT'; 'Reason' = "No segment matching '$key'"; '_sort' = Get-IpSortKey $rule.NatIP })
        continue
    }

    foreach ($seg in $segs) {
        $segName = if ($seg.display_name) { $seg.display_name } else { $seg.id }
        $used = @(Get-NsxAll "/policy/api/v1$($seg.path)/ports" | Where-Object { $_.attachment.id })

        if ($used.Count -eq 0) {
            $notMatched.Add([pscustomobject][ordered]@{ 'NAT IP' = $rule.NatIP; 'Rule Name' = $rule.RuleName; 'Gateway' = $rule.Gateway
                'Segment Key' = $key; 'Segment' = $segName; 'Status' = 'NO_USED_PORTS'; 'Reason' = "Segment $segName has no used ports"; '_sort' = Get-IpSortKey $rule.NatIP })
            continue
        }

        $port  = $used[0]                                  # first used port on the segment
        $vif   = $vifByAtt[$port.attachment.id]
        $vm    = if ($vif) { $vmName[$vif.owner_vm_id] } else { '' }
        $vmIps = if ($vif) { Format-Ip ($vif.ip_address_info.ip_addresses | Where-Object { $_ }) } else { '' }

        $groups = @(@(Get-GroupAssociations $seg.path) + @(Get-GroupAssociations $port.path) | Sort-Object -Unique)
        if ($ExcludeGroupRegex) { $groups = @($groups | Where-Object { $_ -notmatch $ExcludeGroupRegex }) }

        if ($groups.Count -eq 0) {
            $notMatched.Add([pscustomobject][ordered]@{ 'NAT IP' = $rule.NatIP; 'Rule Name' = $rule.RuleName; 'Gateway' = $rule.Gateway
                'Segment Key' = $key; 'Segment' = $segName; 'Status' = 'NO_GROUPS'; 'Reason' = "No groups for segment $segName / port $($port.display_name)"; '_sort' = Get-IpSortKey $rule.NatIP })
            continue
        }

        $mapping.Add([pscustomobject][ordered]@{
            'NAT IP'          = $rule.NatIP
            'Rule Name'       = $rule.RuleName
            'Security Groups' = $groups -join $GroupSeparator
            'Group Count'     = $groups.Count
            'Segment'         = $segName
            'Port Checked'    = $port.display_name
            'VM'              = $vm
            'VM IP'           = $vmIps
            'Source'          = $rule.Source
            'Gateway'         = $rule.Gateway
            'Gateway Type'    = $rule.GatewayType
            'Action'          = $rule.Action
            'Enabled'         = $rule.Enabled
            '_sort'           = Get-IpSortKey $rule.NatIP
        })
    }
}
Write-Progress -Activity 'Correlating NAT rules' -Completed

$mapping    = @($mapping    | Sort-Object _sort, 'Rule Name', Segment | Select-Object * -ExcludeProperty _sort)
$notMatched = @($notMatched | Sort-Object _sort, 'Rule Name'          | Select-Object * -ExcludeProperty _sort)

# ---------------------------------------------------------------------------
# 4. Export
# ---------------------------------------------------------------------------
if (-not (Get-Module -ListAvailable ImportExcel)) {
    Write-Host "> ImportExcel module not found, installing for current user ..." -ForegroundColor Yellow
    try { Install-Module ImportExcel -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop }
    catch { Write-Warning "Could not install ImportExcel: $($_.Exception.Message)" }
}

# IP columns stay TEXT (otherwise Italian Excel turns 203.0.113.10 into 203011310)
$textColumns = 'NAT IP', 'VM IP', 'Source', 'Rule Name', 'Segment', 'Segment Key'

if (Get-Module -ListAvailable ImportExcel) {
    Import-Module ImportExcel
    if (Test-Path $OutputPath) { Remove-Item $OutputPath -Force }
    $xl = @{ Path = $OutputPath; AutoSize = $true; AutoFilter = $true; FreezeTopRow = $true; BoldTopRow = $true; NoNumberConversion = $textColumns }
    if ($mapping.Count)    { $mapping    | Export-Excel @xl -WorksheetName 'SNAT-SG Mapping' -TableStyle Medium2 }
    if ($notMatched.Count) { $notMatched | Export-Excel @xl -WorksheetName 'Not Matched'     -TableStyle Medium3 }
    if ($mapping.Count -or $notMatched.Count) {
        # wrap long group lists
        $pkg = Open-ExcelPackage $OutputPath
        $ws = $pkg.Workbook.Worksheets['SNAT-SG Mapping']
        if ($ws) { $ws.Column(3).Width = 70; $ws.Column(3).Style.WrapText = $true }
        Close-ExcelPackage $pkg
        Write-Host "`nExcel written: $OutputPath" -ForegroundColor Green
    }
} else {
    $stem = [IO.Path]::ChangeExtension($OutputPath, $null).TrimEnd('.')
    $mapping    | Export-Csv "$stem`_mapping.csv"     -NoTypeInformation -Encoding UTF8
    $notMatched | Export-Csv "$stem`_not_matched.csv" -NoTypeInformation -Encoding UTF8
    Write-Warning "ImportExcel unavailable - CSV files written to $stem`_*.csv"
}

$rulesOk = @($mapping | Select-Object -ExpandProperty 'Rule Name' -Unique).Count
Write-Host ("Done: {0} NAT rules, {1} rules mapped ({2} rule/segment rows), {3} not-matched lines." -f $natRules.Count, $rulesOk, $mapping.Count, $notMatched.Count)
