<#
.SYNOPSIS
    NSX inventory / assessment report.

.DESCRIPTION
    Connects to an NSX Manager (NSX-T 3.2+, NSX 4.x, NSX 9.x) via REST API and collects:
      - NSX Manager cluster, version, vCenters (compute managers) and clusters managed
      - Segments (overlay / VLAN-backed) and connected VMs
      - Tier-0 / Tier-1 gateways and Edge clusters (number of Edge nodes)
      - Services in use: DFW (policies, rules, groups), Load Balancer, VPN, NAT
      - Detailed lists: DFW rules, Gateway Firewall rules (per gateway / shared),
        NAT rules per gateway, IP pools and IP blocks, LB VIPs and pool members,
        security groups / IP sets with their configured members

    Read-only: only GET calls are issued. A read-only NSX user (Auditor role) is enough.

.PARAMETER NsxManager
    FQDN or IP of the NSX Manager (or cluster VIP).

.PARAMETER Credential
    NSX credential. If omitted, you will be prompted.

.PARAMETER SkipCertificateCheck
    Ignore TLS certificate validation (self-signed certificates).

.PARAMETER ExportPath
    Optional folder. If set, exports an Excel workbook (one sheet per section) plus a JSON
    with the full report. Excel export uses the ImportExcel module (no Excel installation
    required); if the module is missing it is installed for the current user.
    If ImportExcel cannot be installed (e.g. offline), CSV files are produced instead.

.PARAMETER NoJson
    Skip the JSON export.

.PARAMETER IncludeEffectiveMembers
    Also query the realized (effective) VMs and IP addresses of every security group.
    Adds 2 API calls per group: can be slow with many hundreds of groups.

.EXAMPLE
    .\Get-NsxInventory.ps1 -NsxManager nsx01.lab.local -SkipCertificateCheck

.EXAMPLE
    $cred = Get-Credential admin
    .\Get-NsxInventory.ps1 -NsxManager nsx01.lab.local -Credential $cred -SkipCertificateCheck -ExportPath C:\Temp\NSX
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$NsxManager,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$SkipCertificateCheck,

    [string]$ExportPath,

    [switch]$NoJson,

    [switch]$IncludeEffectiveMembers
)

$ErrorActionPreference = 'Stop'

#region ---------- Connection setup ----------------------------------------------------------

if (-not $Credential) { $Credential = Get-Credential -Message "NSX Manager credentials for $NsxManager" }

$pair    = '{0}:{1}' -f $Credential.UserName, $Credential.GetNetworkCredential().Password
$b64     = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair))
$Headers = @{ Authorization = "Basic $b64"; Accept = 'application/json' }
$BaseUri = "https://$NsxManager"

$RestExtra = @{}
if ($PSVersionTable.PSVersion.Major -ge 6) {
    if ($SkipCertificateCheck) { $RestExtra.SkipCertificateCheck = $true }
}
else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if ($SkipCertificateCheck) {
        if (-not ('TrustAllCertsPolicy' -as [type])) {
            Add-Type -TypeDefinition @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCertsPolicy : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint sp, X509Certificate cert, WebRequest req, int problem) { return true; }
}
"@
        }
        [Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
    }
}

function Invoke-NsxGet {
    param([string]$Path, [switch]$Quiet)
    try {
        Invoke-RestMethod -Uri ($BaseUri + $Path) -Headers $Headers -Method Get @RestExtra
    }
    catch {
        if (-not $Quiet) { Write-Verbose "GET $Path failed: $($_.Exception.Message)" }
        $null
    }
}

# Returns all results of a list API, following the cursor
function Get-NsxAll {
    param([string]$Path, [switch]$Quiet)
    $all    = New-Object System.Collections.ArrayList
    $cursor = $null
    $sep    = if ($Path.Contains('?')) { '&' } else { '?' }
    do {
        $p = "$Path$($sep)page_size=1000"
        if ($cursor) { $p += "&cursor=$([uri]::EscapeDataString($cursor))" }
        $r = Invoke-NsxGet -Path $p -Quiet:$Quiet
        if (-not $r) { break }
        if ($r.results) { [void]$all.AddRange(@($r.results)) }
        $cursor = $r.cursor
    } while ($cursor)
    , $all.ToArray()
}

function Get-Name { param($Path, $Map) if ($Path -and $Map.ContainsKey($Path)) { $Map[$Path] } elseif ($Path) { ($Path -split '/')[-1] } else { '' } }

$EP = '/policy/api/v1/infra/sites/default/enforcement-points/default'

# Quick connectivity / auth test
$nodeVersion = Invoke-NsxGet -Path '/api/v1/node/version'
if (-not $nodeVersion) {
    throw "Unable to connect to https://$NsxManager (check FQDN, credentials, certificate - try -SkipCertificateCheck)."
}
Write-Host "Connected to $NsxManager - NSX $($nodeVersion.product_version)" -ForegroundColor Green

#endregion

#region ---------- 1. NSX Manager, version, vCenters, clusters -------------------------------

Write-Host "Collecting NSX Manager / vCenter info..." -ForegroundColor Cyan

$clusterCfg    = Invoke-NsxGet '/api/v1/cluster'
$clusterStatus = Invoke-NsxGet '/api/v1/cluster/status'
$vip           = Invoke-NsxGet '/api/v1/cluster/api-virtual-ip' -Quiet

$managerNodes = foreach ($n in @($clusterCfg.nodes)) {
    [pscustomobject]@{
        Fqdn   = $n.fqdn
        NodeId = $n.node_uuid
        Ip     = ($n.entities | Where-Object { $_.entity_type -eq 'MANAGER' } | Select-Object -First 1).ip_address
    }
}

$nsxManagerInfo = [pscustomobject]@{
    NsxManager     = $NsxManager
    ProductVersion = $nodeVersion.product_version
    NodeVersion    = $nodeVersion.node_version
    ClusterId      = $clusterCfg.cluster_id
    ClusterStatus  = $clusterStatus.mgmt_cluster_status.status
    ControlStatus  = $clusterStatus.control_cluster_status.status
    VirtualIp      = if ($vip -and $vip.ip_address -and $vip.ip_address -ne '0.0.0.0') { $vip.ip_address } else { '' }
    ManagerNodes   = (@($managerNodes) | ForEach-Object { if ($_.Fqdn) { $_.Fqdn } else { $_.Ip } }) -join ', '
    ManagerCount   = @($managerNodes).Count
}

# Compute managers (vCenters)
$computeManagers = Get-NsxAll '/api/v1/fabric/compute-managers'
$cmMap = @{}
$vCenters = foreach ($cm in $computeManagers) {
    $st = Invoke-NsxGet "/api/v1/fabric/compute-managers/$($cm.id)/status" -Quiet
    $cmMap[$cm.id] = $cm.display_name
    [pscustomobject]@{
        vCenter          = $cm.display_name
        Server           = $cm.server
        Type             = $cm.origin_type
        Version          = $st.version
        Connection       = $st.connection_status
        Registration     = $st.registration_status
        TrustEnabled     = $cm.create_service_account
    }
}

# Clusters managed (compute collections) and NSX preparation state
$computeCollections = Get-NsxAll '/api/v1/fabric/compute-collections'
$tnc = Get-NsxAll "$EP/transport-node-collections" -Quiet
if (-not $tnc -or $tnc.Count -eq 0) { $tnc = Get-NsxAll '/api/v1/transport-node-collections' -Quiet }
$preparedCcIds = @($tnc | ForEach-Object { $_.compute_collection_id })

$clusters = foreach ($cc in $computeCollections) {
    [pscustomobject]@{
        Cluster        = $cc.display_name
        vCenter        = if ($cmMap.ContainsKey($cc.origin_id)) { $cmMap[$cc.origin_id] } else { $cc.origin_id }
        NsxPrepared    = ($preparedCcIds -contains $cc.external_id)
        ExternalId     = $cc.external_id
    }
}

# Host transport nodes (for info)
$hostTns = Get-NsxAll "$EP/host-transport-nodes" -Quiet
if (-not $hostTns -or $hostTns.Count -eq 0) { $hostTns = Get-NsxAll '/api/v1/transport-nodes?node_types=HostNode' -Quiet }

#endregion

#region ---------- 2. Segments and connected VMs ---------------------------------------------

Write-Host "Collecting segments and VM connectivity..." -ForegroundColor Cyan

$transportZones = Get-NsxAll "$EP/transport-zones"
$tzMap = @{}
foreach ($tz in $transportZones) { $tzMap[$tz.path] = $tz }

$segmentsRaw = Get-NsxAll '/policy/api/v1/infra/segments'

# VM inventory and VIFs
$vms  = Get-NsxAll '/api/v1/fabric/virtual-machines'
$vifs = Get-NsxAll '/api/v1/fabric/vifs'
$vmNameById = @{}
foreach ($vm in $vms) { $vmNameById[$vm.external_id] = $vm.display_name }
$vmByAttachment = @{}
foreach ($v in $vifs) { if ($v.lport_attachment_id) { $vmByAttachment[$v.lport_attachment_id] = $v.owner_vm_id } }

# Map logical ports -> logical switch (MP API, fastest); fallback per-segment policy ports
$vmsBySwitch  = @{}   # key = segment unique_id (MP logical switch id)
$lports = Get-NsxAll '/api/v1/logical-ports' -Quiet
$useMpPorts = ($lports -and $lports.Count -gt 0)
if ($useMpPorts) {
    foreach ($lp in $lports) {
        $att = $lp.attachment.id
        if ($att -and $vmByAttachment.ContainsKey($att)) {
            if (-not $vmsBySwitch.ContainsKey($lp.logical_switch_id)) {
                $vmsBySwitch[$lp.logical_switch_id] = New-Object System.Collections.Generic.HashSet[string]
            }
            [void]$vmsBySwitch[$lp.logical_switch_id].Add($vmByAttachment[$att])
        }
    }
}

$allConnectedVms = New-Object System.Collections.Generic.HashSet[string]
$segmentVmRows   = New-Object System.Collections.ArrayList
$segments = foreach ($s in $segmentsRaw) {
    # Type: from TZ, otherwise from vlan_ids
    $tz     = if ($s.transport_zone_path -and $tzMap.ContainsKey($s.transport_zone_path)) { $tzMap[$s.transport_zone_path] } else { $null }
    $tzType = if ($tz) { $tz.tz_type } elseif ($s.vlan_ids) { 'VLAN_BACKED' } else { 'OVERLAY_STANDARD' }
    $type   = if ($tzType -like 'VLAN*') { 'VLAN' } else { 'Overlay' }

    $vmSet = New-Object System.Collections.Generic.HashSet[string]
    if ($useMpPorts) {
        if ($s.unique_id -and $vmsBySwitch.ContainsKey($s.unique_id)) { $vmSet = $vmsBySwitch[$s.unique_id] }
    }
    else {
        foreach ($p in (Get-NsxAll "/policy/api/v1/infra/segments/$($s.id)/ports" -Quiet)) {
            $att = $p.attachment.id
            if ($att -and $vmByAttachment.ContainsKey($att)) { [void]$vmSet.Add($vmByAttachment[$att]) }
        }
    }
    foreach ($id in $vmSet) {
        [void]$allConnectedVms.Add($id)
        [void]$segmentVmRows.Add([pscustomobject]@{
            Segment = $s.display_name
            Type    = $type
            VM      = if ($vmNameById.ContainsKey($id)) { $vmNameById[$id] } else { $id }
            VmId    = $id
        })
    }

    [pscustomobject]@{
        Segment        = $s.display_name
        Type           = $type
        TransportZone  = if ($tz) { $tz.display_name } else { (Get-Name $s.transport_zone_path @{}) }
        VlanIds        = ($s.vlan_ids -join ',')
        Subnets        = (@($s.subnets) | ForEach-Object { $_.gateway_address }) -join ', '
        ConnectedTo    = (Get-Name $s.connectivity_path @{})
        AdminState     = $s.admin_state
        ConnectedVMs   = $vmSet.Count
        VMs            = (@($vmSet) | ForEach-Object { if ($vmNameById.ContainsKey($_)) { $vmNameById[$_] } else { $_ } } | Sort-Object) -join '; '
    }
}

#endregion

#region ---------- 3. Gateways and Edge clusters ---------------------------------------------

Write-Host "Collecting gateways and Edge clusters..." -ForegroundColor Cyan

$edgeClustersRaw = Get-NsxAll "$EP/edge-clusters"
$ecMap = @{}
$edgeClusters = foreach ($ec in $edgeClustersRaw) {
    $ecMap[$ec.path] = $ec.display_name
    $nodes = Get-NsxAll "$EP/edge-clusters/$($ec.id)/edge-nodes"
    [pscustomobject]@{
        EdgeCluster = $ec.display_name
        EdgeNodes   = @($nodes).Count
        NodeNames   = (@($nodes) | ForEach-Object { $_.display_name }) -join ', '
    }
}

$t0Raw = Get-NsxAll '/policy/api/v1/infra/tier-0s'
$t1Raw = Get-NsxAll '/policy/api/v1/infra/tier-1s'

$gwNameMap = @{}
foreach ($g in @($t0Raw) + @($t1Raw)) { if ($g) { $gwNameMap[$g.path] = $g.display_name } }

# Locale services cache (used also for VPN)
$localeServices = @{}
foreach ($g in @($t0Raw) + @($t1Raw)) {
    if (-not $g) { continue }
    $tierPath = if ($g.resource_type -eq 'Tier0') { 'tier-0s' } else { 'tier-1s' }
    $localeServices[$g.path] = Get-NsxAll "/policy/api/v1/infra/$tierPath/$($g.id)/locale-services" -Quiet
}

$tier0 = foreach ($g in $t0Raw) {
    $ls = $localeServices[$g.path]
    [pscustomobject]@{
        Tier0       = $g.display_name
        HaMode      = $g.ha_mode
        FailoverMode= $g.failover_mode
        EdgeCluster = (@($ls) | ForEach-Object { Get-Name $_.edge_cluster_path $ecMap } | Where-Object { $_ } | Select-Object -Unique) -join ', '
        IsVrf       = [bool]$g.vrf_config
    }
}

$tier1 = foreach ($g in $t1Raw) {
    $ls = $localeServices[$g.path]
    $ec = (@($ls) | ForEach-Object { Get-Name $_.edge_cluster_path $ecMap } | Where-Object { $_ } | Select-Object -Unique) -join ', '
    [pscustomobject]@{
        Tier1        = $g.display_name
        LinkedTier0  = Get-Name $g.tier0_path $gwNameMap
        EdgeCluster  = if ($ec) { $ec } else { '(DR only)' }
        FailoverMode = $g.failover_mode
        HaMode       = $g.ha_mode
        Advertising  = ($g.route_advertisement_types -join ',')
    }
}

#endregion

#region ---------- 4. Services: DFW, LB, VPN, NAT --------------------------------------------

Write-Host "Collecting services (DFW, Gateway FW, LB, VPN, NAT)..." -ForegroundColor Cyan

# ---- Name resolution for paths (groups, services, profiles, gateways, segments...)
$PathNames = @{}
foreach ($k in $gwNameMap.Keys) { $PathNames[$k] = $gwNameMap[$k] }
foreach ($x in $segmentsRaw)    { $PathNames[$x.path] = $x.display_name }
foreach ($x in $edgeClustersRaw){ $PathNames[$x.path] = $x.display_name }
$groupsRaw = Get-NsxAll '/policy/api/v1/infra/domains/default/groups'
foreach ($x in $groupsRaw) { $PathNames[$x.path] = $x.display_name }
foreach ($x in (Get-NsxAll '/policy/api/v1/infra/services' -Quiet))         { $PathNames[$x.path] = $x.display_name }
foreach ($x in (Get-NsxAll '/policy/api/v1/infra/context-profiles' -Quiet)) { $PathNames[$x.path] = $x.display_name }

$MaxCell = 32000   # Excel cell limit is 32767 chars
function Resolve-NsxPaths {
    param($Items)
    $out = foreach ($i in @($Items)) {
        if ($null -eq $i -or $i -eq '') { continue }
        if ($PathNames.ContainsKey($i)) { $PathNames[$i] }
        elseif ($i -like '/*')          { ($i -split '/')[-1] }
        else                            { $i }
    }
    $str = ($out -join ', ')
    if ($str.Length -gt $MaxCell) { $str = $str.Substring(0, $MaxCell) + ' ...(truncated)' }
    $str
}
function Format-ServiceEntries {
    param($Entries)
    (@($Entries) | ForEach-Object {
        switch ($_.resource_type) {
            'L4PortSetServiceEntry' { '{0}:{1}' -f $_.l4_protocol, (($_.destination_ports -join ',') -replace '^$', 'any') }
            'ICMPTypeServiceEntry'  { '{0} type {1}' -f $_.protocol, $_.icmp_type }
            'IPProtocolServiceEntry'{ 'IP proto {0}' -f $_.protocol_number }
            default                 { $_.resource_type }
        }
    }) -join ', '
}
function Get-GatewaysFromPaths {
    # Extracts gateway names from scope paths (gateway, locale-service or interface paths)
    param($Paths)
    @(@($Paths) | ForEach-Object {
        if ($_ -match '^(/infra/tier-[01]s/[^/]+)') {
            if ($gwNameMap.ContainsKey($Matches[1])) { $gwNameMap[$Matches[1]] } else { ($Matches[1] -split '/')[-1] }
        }
    } | Select-Object -Unique)
}
function Test-Any { param($Arr) $a = @($Arr | Where-Object { $_ }); ($a.Count -eq 0) -or ($a -contains 'ANY') }

# ---- Distributed Firewall
$dfwCategoryOrder = @{ Ethernet = 0; Emergency = 1; Infrastructure = 2; Environment = 3; Application = 4 }
$dfwPoliciesRaw = Get-NsxAll '/policy/api/v1/infra/domains/default/security-policies'
$dfwRuleRows    = New-Object System.Collections.ArrayList
$dfwPolicies = foreach ($p in $dfwPoliciesRaw) {
    $rules = Get-NsxAll "/policy/api/v1/infra/domains/default/security-policies/$($p.id)/rules"
    foreach ($r in $rules) {
        $appliedTo = if (Test-Any $r.scope) { if (Test-Any $p.scope) { 'DFW' } else { Resolve-NsxPaths $p.scope } } else { Resolve-NsxPaths $r.scope }
        [void]$dfwRuleRows.Add([pscustomobject]@{
            CategoryOrder   = if ($dfwCategoryOrder.ContainsKey($p.category)) { $dfwCategoryOrder[$p.category] } else { 9 }
            Category        = $p.category
            PolicySeq       = $p.sequence_number
            Policy          = $p.display_name
            PolicyAppliedTo = if (Test-Any $p.scope) { 'DFW' } else { Resolve-NsxPaths $p.scope }
            PolicyStateful  = $p.stateful
            PolicyLocked    = $p.locked
            RuleSeq         = $r.sequence_number
            RuleId          = $r.rule_id
            Rule            = $r.display_name
            Sources         = Resolve-NsxPaths $r.source_groups
            SourcesNegated  = [bool]$r.sources_excluded
            Destinations    = Resolve-NsxPaths $r.destination_groups
            DestNegated     = [bool]$r.destinations_excluded
            Services        = Resolve-NsxPaths $r.services
            ServiceEntries  = Format-ServiceEntries $r.service_entries
            ContextProfiles = Resolve-NsxPaths $r.profiles
            AppliedTo       = $appliedTo
            Action          = $r.action
            Direction       = $r.direction
            IpProtocol      = $r.ip_protocol
            Enabled         = -not [bool]$r.disabled
            Logged          = [bool]$r.logged
            LogLabel        = $r.tag
            Notes           = $r.notes
            Description     = $r.description
            IsDefaultPolicy = [bool]$p.is_default
            Path            = $r.path
        })
    }
    [pscustomobject]@{
        Policy    = $p.display_name
        Category  = $p.category
        IsDefault = [bool]$p.is_default
        Stateful  = $p.stateful
        Rules     = @($rules).Count
        Disabled  = @($rules | Where-Object { $_.disabled }).Count
    }
}
$dfwRuleRows = @($dfwRuleRows | Sort-Object CategoryOrder, PolicySeq, RuleSeq | Select-Object * -ExcludeProperty CategoryOrder)

$userGroups  = @($groupsRaw | Where-Object { -not $_._system_owned -and $_._create_user -ne 'system' })

# ---- Security groups / IP sets: configured definition, one row per criterion or value
$groupMemberRows = New-Object System.Collections.ArrayList
$groupEffRows    = New-Object System.Collections.ArrayList

function Add-GroupExpressionRows {
    # Walks a group expression tree, adds one row per configured value and returns a readable definition
    param($Group, $Expressions, [int]$Level = 0)
    $parts = foreach ($e in @($Expressions)) {
        if (-not $e) { continue }
        $rowBase = @{ Group = $Group.display_name; Level = $Level; ExpressionType = $e.resource_type }
        switch ($e.resource_type) {
            'ConjunctionOperator' { $e.conjunction_operator }
            'NestedExpression' {
                '(' + (Add-GroupExpressionRows -Group $Group -Expressions $e.expressions -Level ($Level + 1)) + ')'
            }
            'Condition' {
                $val = $e.value
                if ($e.key -eq 'Tag' -and $val -match '\|') { $val = "scope '$($val.Split('|')[0])' tag '$($val.Split('|',2)[1])'" }
                $txt = '{0} {1} {2} {3}' -f $e.member_type, $e.key, $e.operator, $val
                if ($e.scope_operator) { $txt += " (scope op $($e.scope_operator))" }
                [void]$groupMemberRows.Add([pscustomobject]($rowBase + @{ MemberType = $e.member_type; Key = $e.key; Operator = $e.operator; Value = $e.value }))
                $txt
            }
            'IPAddressExpression' {
                foreach ($ip in @($e.ip_addresses)) {
                    [void]$groupMemberRows.Add([pscustomobject]($rowBase + @{ MemberType = 'IPAddress'; Key = ''; Operator = ''; Value = $ip }))
                }
                'IP[' + (@($e.ip_addresses) -join ', ') + ']'
            }
            'MACAddressExpression' {
                foreach ($m in @($e.mac_addresses)) {
                    [void]$groupMemberRows.Add([pscustomobject]($rowBase + @{ MemberType = 'MACAddress'; Key = ''; Operator = ''; Value = $m }))
                }
                'MAC[' + (@($e.mac_addresses) -join ', ') + ']'
            }
            'PathExpression' {
                $names = foreach ($pth in @($e.paths)) {
                    $mt = if ($pth -match '/(segments|groups|tier-[01]s|ports|virtual-machines|vpcs|subnets)/') { $Matches[1] } else { 'Path' }
                    $n  = Resolve-NsxPaths $pth
                    [void]$groupMemberRows.Add([pscustomobject]($rowBase + @{ MemberType = $mt; Key = 'Path'; Operator = ''; Value = $n }))
                    "${mt}:$n"
                }
                'Members[' + ($names -join ', ') + ']'
            }
            'ExternalIDExpression' {
                $names = foreach ($x in @($e.external_ids)) {
                    $n = if ($vmNameById.ContainsKey($x)) { $vmNameById[$x] } else { $x }
                    [void]$groupMemberRows.Add([pscustomobject]($rowBase + @{ MemberType = $e.member_type; Key = 'ExternalId'; Operator = ''; Value = $n }))
                    $n
                }
                "$($e.member_type)[" + ($names -join ', ') + ']'
            }
            'IdentityGroupExpression' {
                $names = foreach ($ig in @($e.identity_groups)) {
                    [void]$groupMemberRows.Add([pscustomobject]($rowBase + @{ MemberType = 'IdentityGroup'; Key = $ig.domain_base_distinguished_name; Operator = ''; Value = $ig.distinguished_name }))
                    $ig.distinguished_name
                }
                'AD[' + ($names -join '; ') + ']'
            }
            default {
                [void]$groupMemberRows.Add([pscustomobject]($rowBase + @{ MemberType = ''; Key = ''; Operator = ''; Value = ($e | ConvertTo-Json -Compress -Depth 4) }))
                $e.resource_type
            }
        }
    }
    ($parts -join ' ')
}

$securityGroups = foreach ($g in ($groupsRaw | Sort-Object display_name)) {
    $before = $groupMemberRows.Count
    $def    = Add-GroupExpressionRows -Group $g -Expressions $g.expression
    $types  = @($g.expression | Where-Object { $_ -and $_.resource_type -ne 'ConjunctionOperator' } | ForEach-Object { $_.resource_type } | Select-Object -Unique)
    $kind   = if ($types.Count -eq 0) { 'Empty' }
              elseif (@($types | Where-Object { $_ -notin 'IPAddressExpression', 'MACAddressExpression' }).Count -eq 0) { 'IP Set' }
              elseif ($types -contains 'IdentityGroupExpression') { 'Identity (IDFW)' }
              elseif (@($types | Where-Object { $_ -ne 'Condition' -and $_ -ne 'NestedExpression' }).Count -eq 0) { 'Dynamic' }
              else { 'Static / Mixed' }
    $userDefined = (-not $g._system_owned -and $g._create_user -ne 'system')

    $effVms = ''; $effIps = ''; $effVmCount = ''; $effIpCount = ''
    if ($IncludeEffectiveMembers) {
        $vmsEff = Get-NsxAll "/policy/api/v1/infra/domains/default/groups/$($g.id)/members/virtual-machines" -Quiet
        $ipsEff = Get-NsxAll "/policy/api/v1/infra/domains/default/groups/$($g.id)/members/ip-addresses" -Quiet
        $effVmCount = @($vmsEff).Count
        $effIpCount = @($ipsEff).Count
        foreach ($v in $vmsEff) { [void]$groupEffRows.Add([pscustomobject]@{ Group = $g.display_name; MemberType = 'VirtualMachine'; Member = $v.display_name }) }
        foreach ($i in $ipsEff) { [void]$groupEffRows.Add([pscustomobject]@{ Group = $g.display_name; MemberType = 'IPAddress'; Member = "$i" }) }
    }

    [pscustomobject]@{
        Group            = $g.display_name
        GroupKind        = $kind
        GroupType        = ($g.group_type -join ',')
        UserDefined      = $userDefined
        ConfiguredValues = $groupMemberRows.Count - $before
        Definition       = if ($def.Length -gt $MaxCell) { $def.Substring(0, $MaxCell) + ' ...(truncated)' } else { $def }
        EffectiveVMs     = $effVmCount
        EffectiveIPs     = $effIpCount
        Description      = $g.description
        Tags             = (@($g.tags) | ForEach-Object { "$($_.scope)|$($_.tag)" }) -join ', '
        Path             = $g.path
    }
}
$groupMemberRows = @($groupMemberRows | Select-Object Group, Level, ExpressionType, MemberType, Key, Operator, Value)

# ---- Gateway Firewall (per gateway and shared)
$gwCategoryOrder = @{ Emergency = 0; SystemRules = 1; SharedPreRules = 2; LocalGatewayRules = 3; AutoServiceRules = 4; Default = 5 }
$gwPolicies  = Get-NsxAll '/policy/api/v1/infra/domains/default/gateway-policies' -Quiet
$gwFwRuleRows = New-Object System.Collections.ArrayList
foreach ($gp in $gwPolicies) {
    foreach ($r in (Get-NsxAll "/policy/api/v1/infra/domains/default/gateway-policies/$($gp.id)/rules" -Quiet)) {
        $effScope = if (Test-Any $r.scope) { $gp.scope } else { $r.scope }
        $gws      = Get-GatewaysFromPaths $effScope
        $scopeType = if ($gp.category -eq 'SharedPreRules' -or $gws.Count -gt 1) { 'Shared' }
                     elseif ($gws.Count -eq 1)                                    { 'Gateway' }
                     else                                                          { 'Shared (ANY)' }
        [void]$gwFwRuleRows.Add([pscustomobject]@{
            CategoryOrder  = if ($gwCategoryOrder.ContainsKey($gp.category)) { $gwCategoryOrder[$gp.category] } else { 9 }
            ScopeType      = $scopeType
            Gateways       = ($gws -join ', ')
            Category       = $gp.category
            PolicySeq      = $gp.sequence_number
            Policy         = $gp.display_name
            RuleSeq        = $r.sequence_number
            RuleId         = $r.rule_id
            Rule           = $r.display_name
            Sources        = Resolve-NsxPaths $r.source_groups
            SourcesNegated = [bool]$r.sources_excluded
            Destinations   = Resolve-NsxPaths $r.destination_groups
            DestNegated    = [bool]$r.destinations_excluded
            Services       = Resolve-NsxPaths $r.services
            ServiceEntries = Format-ServiceEntries $r.service_entries
            Profiles       = Resolve-NsxPaths $r.profiles
            AppliedTo      = Resolve-NsxPaths $effScope
            Action         = $r.action
            Direction      = $r.direction
            IpProtocol     = $r.ip_protocol
            Enabled        = -not [bool]$r.disabled
            Logged         = [bool]$r.logged
            LogLabel       = $r.tag
            Notes          = $r.notes
            Path           = $r.path
        })
    }
}
$gwFwRuleRows = @($gwFwRuleRows | Sort-Object CategoryOrder, PolicySeq, RuleSeq | Select-Object * -ExcludeProperty CategoryOrder)
$gwRuleCount  = $gwFwRuleRows.Count

# Rules per gateway (shared rules counted on every gateway they apply to)
$gwFwByGateway = foreach ($gwName in ($gwFwRuleRows | ForEach-Object { $_.Gateways -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)) {
    $rs = @($gwFwRuleRows | Where-Object { ($_.Gateways -split ', ') -contains $gwName })
    [pscustomobject]@{
        Gateway     = $gwName
        TotalRules  = $rs.Count
        GatewayOnly = @($rs | Where-Object ScopeType -eq 'Gateway').Count
        Shared      = @($rs | Where-Object ScopeType -eq 'Shared').Count
        Disabled    = @($rs | Where-Object { -not $_.Enabled }).Count
    }
}

$dfwStatus = Invoke-NsxGet '/api/v1/firewall/status' -Quiet

$dfwSummary = [pscustomobject]@{
    DfwEnabled            = if ($dfwStatus) { $dfwStatus.global_status } else { 'n/a' }
    SecurityPolicies      = @($dfwPolicies).Count
    SecurityPoliciesUser  = @($dfwPolicies | Where-Object { -not $_.IsDefault }).Count
    DfwRulesTotal         = ($dfwPolicies | Measure-Object Rules -Sum).Sum
    DfwRulesUser          = ($dfwPolicies | Where-Object { -not $_.IsDefault } | Measure-Object Rules -Sum).Sum
    GroupsTotal           = @($groupsRaw).Count
    GroupsUserDefined     = $userGroups.Count
    GatewayPolicies       = @($gwPolicies).Count
    GatewayFirewallRules  = $gwRuleCount
}
$dfwByCategory = $dfwPolicies | Group-Object Category | ForEach-Object {
    [pscustomobject]@{ Category = $_.Name; Policies = $_.Count; Rules = ($_.Group | Measure-Object Rules -Sum).Sum }
}

# ---- Load Balancer (NSX native LB)
$lbServices = Get-NsxAll '/policy/api/v1/infra/lb-services' -Quiet
$lbVs       = Get-NsxAll '/policy/api/v1/infra/lb-virtual-servers' -Quiet
$lbPools    = Get-NsxAll '/policy/api/v1/infra/lb-pools' -Quiet
$loadBalancers = foreach ($lb in $lbServices) {
    [pscustomobject]@{
        LbService      = $lb.display_name
        Size           = $lb.size
        Enabled        = $lb.enabled
        AttachedTo     = Get-Name $lb.connectivity_path $gwNameMap
        VirtualServers = @($lbVs | Where-Object { $_.lb_service_path -eq $lb.path }).Count
    }
}

# LB profiles -> names
foreach ($u in 'lb-app-profiles', 'lb-persistence-profiles', 'lb-monitor-profiles', 'lb-client-ssl-profiles', 'lb-server-ssl-profiles') {
    foreach ($x in (Get-NsxAll "/policy/api/v1/infra/$u" -Quiet)) { $PathNames[$x.path] = $x.display_name }
}
foreach ($x in $lbServices) { $PathNames[$x.path] = $x.display_name }
foreach ($x in $lbPools)    { $PathNames[$x.path] = $x.display_name }

# ---- LB virtual servers (VIPs)
$poolToVips = @{}
function Add-PoolVip { param($PoolPath, $VipName, $Role)
    if (-not $PoolPath) { return }
    if (-not $poolToVips.ContainsKey($PoolPath)) { $poolToVips[$PoolPath] = New-Object System.Collections.ArrayList }
    [void]$poolToVips[$PoolPath].Add("$VipName ($Role)")
}
$lbVipRows = foreach ($v in ($lbVs | Sort-Object display_name)) {
    Add-PoolVip $v.pool_path       $v.display_name 'default'
    Add-PoolVip $v.sorry_pool_path $v.display_name 'sorry'
    foreach ($rule in @($v.rules)) {
        foreach ($act in @($rule.actions)) { if ($act.pool_id) { Add-PoolVip $act.pool_id $v.display_name 'rule' } }
    }
    [pscustomobject]@{
        VirtualServer      = $v.display_name
        IpAddress          = $v.ip_address
        Ports              = ($v.ports -join ',')
        Enabled            = $v.enabled
        LbService          = Resolve-NsxPaths $v.lb_service_path
        Gateway            = Resolve-NsxPaths (@($lbServices | Where-Object { $_.path -eq $v.lb_service_path }).connectivity_path)
        DefaultPool        = Resolve-NsxPaths $v.pool_path
        SorryPool          = Resolve-NsxPaths $v.sorry_pool_path
        AppProfile         = Resolve-NsxPaths $v.application_profile_path
        PersistenceProfile = Resolve-NsxPaths $v.lb_persistence_profile_path
        ClientSslProfile   = Resolve-NsxPaths $v.client_ssl_profile_binding.ssl_profile_path
        ServerSslProfile   = Resolve-NsxPaths $v.server_ssl_profile_binding.ssl_profile_path
        DefaultCertificate = Resolve-NsxPaths $v.client_ssl_profile_binding.default_certificate_path
        MemberPorts        = ($v.default_pool_member_ports -join ',')
        MaxConcurrentConn  = $v.max_concurrent_connections
        AccessLog          = $v.access_log_enabled
        LbRules            = @($v.rules).Count
        Description        = $v.description
    }
}

# ---- LB pools and members (one row per member)
function Merge-Ordered { param($A, $B) $h = [ordered]@{}; foreach ($k in $A.Keys) { $h[$k] = $A[$k] }; foreach ($k in $B.Keys) { $h[$k] = $B[$k] }; [pscustomobject]$h }
$lbPoolMemberRows = New-Object System.Collections.ArrayList
foreach ($pool in ($lbPools | Sort-Object display_name)) {
    $vipNames = if ($poolToVips.ContainsKey($pool.path)) { ($poolToVips[$pool.path] | Select-Object -Unique) -join ', ' } else { '(not used by any VIP)' }

    # Runtime member status (best effort) from each LB service that uses the pool
    $statusMap = @{}
    $lbsIds = @($lbVs | Where-Object { $_.pool_path -eq $pool.path -or $_.sorry_pool_path -eq $pool.path } |
                ForEach-Object { ($_.lb_service_path -split '/')[-1] } | Select-Object -Unique)
    foreach ($lbsId in $lbsIds) {
        $st = Invoke-NsxGet "/policy/api/v1/infra/lb-services/$lbsId/lb-pools/$($pool.id)/detailed-status" -Quiet
        $stList = if ($st.results) { $st.results } else { @($st) }
        foreach ($x in $stList) { foreach ($m in @($x.members)) { if ($m) { $statusMap["$($m.ip_address):$($m.port)"] = $m.status } } }
    }

    $base = [ordered]@{
        Pool           = $pool.display_name
        AssociatedVIPs = $vipNames
        Algorithm      = $pool.algorithm
        ActiveMonitors = Resolve-NsxPaths $pool.active_monitor_paths
        PassiveMonitor = Resolve-NsxPaths $pool.passive_monitor_path
        SnatMode       = $pool.snat_translation.type
        MinActive      = $pool.min_active_members
    }
    $rows = @()
    foreach ($m in @($pool.members)) {
        if (-not $m) { continue }
        $k = "$($m.ip_address):$($m.port)"
        $rows += (Merge-Ordered $base ([ordered]@{
            MemberType = 'Static'; MemberName = $m.display_name; IpAddress = $m.ip_address; Port = $m.port
            Weight = $m.weight; AdminState = $m.admin_state; Backup = [bool]$m.backup_member
            MaxConcurrentConn = $m.max_concurrent_connections
            RuntimeStatus = if ($statusMap.ContainsKey($k)) { $statusMap[$k] } elseif ($statusMap.ContainsKey("$($m.ip_address):")) { $statusMap["$($m.ip_address):"] } else { '' }
        }))
    }
    if ($pool.member_group) {
        $rows += (Merge-Ordered $base ([ordered]@{
            MemberType = 'Group'; MemberName = Resolve-NsxPaths $pool.member_group.group_path; IpAddress = '(dynamic)'
            Port = $pool.member_group.port; Weight = ''; AdminState = ''; Backup = ''; MaxConcurrentConn = $pool.member_group.max_ip_list_size
            RuntimeStatus = ''
        }))
    }
    if ($rows.Count -eq 0) {
        $rows += (Merge-Ordered $base ([ordered]@{ MemberType = '(no members)'; MemberName = ''; IpAddress = ''; Port = ''; Weight = ''; AdminState = ''; Backup = ''; MaxConcurrentConn = ''; RuntimeStatus = '' }))
    }
    foreach ($r in $rows) { [void]$lbPoolMemberRows.Add($r) }
}

# ---- VPN (IPsec / L2VPN on T0 and T1)
$vpnSeen = @{}
$vpn = New-Object System.Collections.ArrayList
function Add-VpnServices {
    param([string]$BasePath, [string]$Gateway)
    foreach ($kind in @('ipsec-vpn-services', 'l2vpn-services')) {
        foreach ($svc in (Get-NsxAll "$BasePath/$kind" -Quiet)) {
            if ($vpnSeen.ContainsKey($svc.path)) { continue }
            $vpnSeen[$svc.path] = $true
            $sessions = Get-NsxAll "$BasePath/$kind/$($svc.id)/sessions" -Quiet
            [void]$vpn.Add([pscustomobject]@{
                Gateway  = $Gateway
                Type     = if ($kind -like 'ipsec*') { 'IPsec' } else { 'L2VPN' }
                Service  = $svc.display_name
                Enabled  = $svc.enabled
                Sessions = @($sessions).Count
                SessionTypes = (@($sessions) | ForEach-Object { $_.resource_type } | Select-Object -Unique) -join ', '
            })
        }
    }
}
foreach ($g in @($t0Raw) + @($t1Raw)) {
    if (-not $g) { continue }
    $tierPath = if ($g.resource_type -eq 'Tier0') { 'tier-0s' } else { 'tier-1s' }
    foreach ($ls in $localeServices[$g.path]) {
        Add-VpnServices -BasePath "/policy/api/v1/infra/$tierPath/$($g.id)/locale-services/$($ls.id)" -Gateway $g.display_name
    }
    if ($tierPath -eq 'tier-1s') {
        Add-VpnServices -BasePath "/policy/api/v1/infra/tier-1s/$($g.id)" -Gateway $g.display_name
    }
}

# ---- NAT (T0 and T1) - summary per gateway/section + full rule list
$natRuleRows = New-Object System.Collections.ArrayList
$nat = foreach ($g in @($t0Raw) + @($t1Raw)) {
    if (-not $g) { continue }
    $tierPath = if ($g.resource_type -eq 'Tier0') { 'tier-0s' } else { 'tier-1s' }
    foreach ($section in @('USER', 'INTERNAL', 'DEFAULT')) {
        $rules = Get-NsxAll "/policy/api/v1/infra/$tierPath/$($g.id)/nat/$section/nat-rules" -Quiet
        if (@($rules).Count -eq 0) { continue }
        foreach ($r in $rules) {
            [void]$natRuleRows.Add([pscustomobject]@{
                Gateway            = $g.display_name
                Tier               = if ($tierPath -eq 'tier-0s') { 'T0' } else { 'T1' }
                Section            = $section
                Seq                = $r.sequence_number
                Rule               = $r.display_name
                Action             = $r.action
                SourceNetwork      = $r.source_network
                DestinationNetwork = $r.destination_network
                TranslatedNetwork  = $r.translated_network
                TranslatedPorts    = $r.translated_ports
                Service            = Resolve-NsxPaths $r.service
                AppliedTo          = if (Test-Any $r.scope) { 'All uplinks' } else { Resolve-NsxPaths $r.scope }
                FirewallMatch      = $r.firewall_match
                Enabled            = [bool]$r.enabled
                Logging            = [bool]$r.logging
                Description        = $r.description
                Path               = $r.path
            })
        }
        [pscustomobject]@{
            Gateway = $g.display_name
            Tier    = if ($tierPath -eq 'tier-0s') { 'T0' } else { 'T1' }
            Section = $section
            Rules   = @($rules).Count
            SNAT    = @($rules | Where-Object { $_.action -like '*SNAT' }).Count
            DNAT    = @($rules | Where-Object { $_.action -like '*DNAT' }).Count
            Other   = @($rules | Where-Object { $_.action -notlike '*SNAT' -and $_.action -notlike '*DNAT' }).Count
        }
    }
}
$natRuleRows = @($natRuleRows | Sort-Object Tier, Gateway, Section, Seq)

# ---- IP Pools and IP Blocks
Write-Host "Collecting IP pools and IP blocks..." -ForegroundColor Cyan
$ipBlocksRaw = Get-NsxAll '/policy/api/v1/infra/ip-blocks' -Quiet
foreach ($x in $ipBlocksRaw) { $PathNames[$x.path] = $x.display_name }
$ipBlocks = foreach ($b in $ipBlocksRaw) {
    [pscustomobject]@{
        IpBlock     = $b.display_name
        Cidr        = $b.cidr
        Visibility  = $b.visibility
        Description = $b.description
        Path        = $b.path
    }
}

$ipPoolsRaw  = Get-NsxAll '/policy/api/v1/infra/ip-pools' -Quiet
$ipPoolRows  = New-Object System.Collections.ArrayList
foreach ($pool in $ipPoolsRaw) {
    $usage   = $pool.pool_usage
    $subnets = Get-NsxAll "/policy/api/v1/infra/ip-pools/$($pool.id)/ip-subnets" -Quiet
    $allocs  = Get-NsxAll "/policy/api/v1/infra/ip-pools/$($pool.id)/ip-allocations" -Quiet
    if (@($subnets).Count -eq 0) { $subnets = @($null) }
    foreach ($sn in $subnets) {
        [void]$ipPoolRows.Add([pscustomobject]@{
            IpPool           = $pool.display_name
            SubnetName       = if ($sn) { $sn.display_name } else { '' }
            SubnetType       = if ($sn) { ($sn.resource_type -replace 'IpAddressPool', '' -replace 'Subnet', '') } else { '(no subnets)' }
            Cidr             = if ($sn) { $sn.cidr } else { '' }
            Ranges           = if ($sn) { (@($sn.allocation_ranges) | ForEach-Object { "$($_.start)-$($_.end)" }) -join ', ' } else { '' }
            GatewayIp        = if ($sn) { $sn.gateway_ip } else { '' }
            DnsServers       = if ($sn) { ($sn.dns_nameservers -join ', ') } else { '' }
            DnsSuffix        = if ($sn) { $sn.dns_suffix } else { '' }
            FromIpBlock      = if ($sn -and $sn.ip_block_path) { Resolve-NsxPaths $sn.ip_block_path } else { '' }
            BlockSubnetSize  = if ($sn) { $sn.size } else { '' }
            PoolTotalIPs     = $usage.total_ids
            PoolAllocatedIPs = $usage.allocated_ids
            PoolAvailableIPs = $usage.available_ids
            StaticAllocations= @($allocs).Count
            Description      = $pool.description
            Path             = $pool.path
        })
    }
}

#endregion

#region ---------- Output --------------------------------------------------------------------

function Write-Section { param([string]$Title) Write-Host "`n=== $Title ===" -ForegroundColor Yellow }

Write-Section 'NSX MANAGER'
$nsxManagerInfo | Format-List

Write-Section "vCENTERS (compute managers: $(@($vCenters).Count))"
$vCenters | Format-Table -AutoSize

Write-Section "CLUSTERS (total: $(@($clusters).Count), NSX prepared: $(@($clusters | Where-Object NsxPrepared).Count), host TN: $(@($hostTns).Count))"
$clusters | Sort-Object vCenter, Cluster | Format-Table Cluster, vCenter, NsxPrepared -AutoSize

$overlayCount = @($segments | Where-Object Type -eq 'Overlay').Count
$vlanCount    = @($segments | Where-Object Type -eq 'VLAN').Count
Write-Section "SEGMENTS (total: $(@($segments).Count) - Overlay: $overlayCount, VLAN: $vlanCount)"
Write-Host ("VMs in NSX inventory: {0} - VMs connected to NSX segments: {1}" -f @($vms).Count, $allConnectedVms.Count)
$segments | Sort-Object Type, Segment | Format-Table Segment, Type, TransportZone, VlanIds, ConnectedTo, ConnectedVMs -AutoSize

Write-Section "EDGE CLUSTERS (total: $(@($edgeClusters).Count), Edge nodes: $(($edgeClusters | Measure-Object EdgeNodes -Sum).Sum))"
$edgeClusters | Format-Table -AutoSize

Write-Section "TIER-0 GATEWAYS ($(@($tier0).Count))"
$tier0 | Format-Table -AutoSize

Write-Section "TIER-1 GATEWAYS ($(@($tier1).Count))"
$tier1 | Format-Table Tier1, LinkedTier0, EdgeCluster, FailoverMode -AutoSize

Write-Section 'DISTRIBUTED FIREWALL / GATEWAY FIREWALL'
$dfwSummary | Format-List
$dfwByCategory | Format-Table -AutoSize
if ($gwFwByGateway) { Write-Host 'Gateway firewall rules per gateway:'; $gwFwByGateway | Format-Table -AutoSize }

Write-Section "LOAD BALANCER (services: $(@($lbServices).Count), virtual servers: $(@($lbVs).Count), pools: $(@($lbPools).Count))"
if ($loadBalancers) { $loadBalancers | Format-Table -AutoSize } else { Write-Host 'Not in use (NSX native LB)' }

Write-Section "VPN (services: $($vpn.Count), sessions: $(($vpn | Measure-Object Sessions -Sum).Sum))"
if ($vpn.Count) { $vpn | Format-Table -AutoSize } else { Write-Host 'Not in use' }

Write-Section "NAT (rules: $(($nat | Measure-Object Rules -Sum).Sum))"
if ($nat) { $nat | Format-Table -AutoSize } else { Write-Host 'Not in use' }

Write-Section "IP POOLS ($(@($ipPoolsRaw).Count)) / IP BLOCKS ($(@($ipBlocks).Count))"
if ($ipPoolRows.Count) { $ipPoolRows | Format-Table IpPool, SubnetType, Cidr, Ranges, PoolAllocatedIPs, PoolAvailableIPs -AutoSize } else { Write-Host 'No IP pools' }
if ($ExportPath) { Write-Host 'Full rule lists (DFW, Gateway FW, NAT) are in the exported workbook.' -ForegroundColor DarkGray }

# ---- Service usage summary
$servicesSummary = [pscustomobject]@{
    DFW_Rules_User      = $dfwSummary.DfwRulesUser
    DFW_Groups_User     = $dfwSummary.GroupsUserDefined
    LoadBalancer        = if (@($lbServices).Count) { 'In use' } else { 'Not in use' }
    VPN                 = if ($vpn.Count) { 'In use' } else { 'Not in use' }
    NAT                 = if (@($nat).Count) { 'In use' } else { 'Not in use' }
}
Write-Section 'SERVICES SUMMARY'
$servicesSummary | Format-List

# ---- Export
if ($ExportPath) {
    if (-not (Test-Path $ExportPath)) { New-Item -ItemType Directory -Path $ExportPath | Out-Null }
    $stamp  = Get-Date -Format 'yyyyMMdd-HHmm'
    $prefix = Join-Path $ExportPath ("NSX-{0}-{1}" -f ($NsxManager -replace '[^\w\.-]', '_'), $stamp)

    # Summary sheet (key figures in a single table)
    $summaryRows = @(
        [pscustomobject]@{ Area = 'NSX Manager';   Item = 'NSX Manager';                 Value = $nsxManagerInfo.NsxManager }
        [pscustomobject]@{ Area = 'NSX Manager';   Item = 'Version';                     Value = $nsxManagerInfo.ProductVersion }
        [pscustomobject]@{ Area = 'NSX Manager';   Item = 'Manager nodes';               Value = $nsxManagerInfo.ManagerCount }
        [pscustomobject]@{ Area = 'NSX Manager';   Item = 'Cluster status';              Value = $nsxManagerInfo.ClusterStatus }
        [pscustomobject]@{ Area = 'NSX Manager';   Item = 'Virtual IP';                  Value = $nsxManagerInfo.VirtualIp }
        [pscustomobject]@{ Area = 'Compute';       Item = 'vCenters';                    Value = @($vCenters).Count }
        [pscustomobject]@{ Area = 'Compute';       Item = 'vCenter list';                Value = (@($vCenters) | ForEach-Object { "$($_.vCenter) ($($_.Version))" }) -join ', ' }
        [pscustomobject]@{ Area = 'Compute';       Item = 'Clusters (total)';            Value = @($clusters).Count }
        [pscustomobject]@{ Area = 'Compute';       Item = 'Clusters NSX prepared';       Value = @($clusters | Where-Object NsxPrepared).Count }
        [pscustomobject]@{ Area = 'Compute';       Item = 'Host transport nodes';        Value = @($hostTns).Count }
        [pscustomobject]@{ Area = 'Segments';      Item = 'Segments (total)';            Value = @($segments).Count }
        [pscustomobject]@{ Area = 'Segments';      Item = 'Overlay segments';            Value = $overlayCount }
        [pscustomobject]@{ Area = 'Segments';      Item = 'VLAN-backed segments';        Value = $vlanCount }
        [pscustomobject]@{ Area = 'Segments';      Item = 'VMs in NSX inventory';        Value = @($vms).Count }
        [pscustomobject]@{ Area = 'Segments';      Item = 'VMs connected to segments';   Value = $allConnectedVms.Count }
        [pscustomobject]@{ Area = 'Gateways';      Item = 'Tier-0 gateways';             Value = @($tier0).Count }
        [pscustomobject]@{ Area = 'Gateways';      Item = 'Tier-1 gateways';             Value = @($tier1).Count }
        [pscustomobject]@{ Area = 'Gateways';      Item = 'Edge clusters';               Value = @($edgeClusters).Count }
        [pscustomobject]@{ Area = 'Gateways';      Item = 'Edge nodes';                  Value = ($edgeClusters | Measure-Object EdgeNodes -Sum).Sum }
        [pscustomobject]@{ Area = 'DFW';           Item = 'DFW status';                  Value = $dfwSummary.DfwEnabled }
        [pscustomobject]@{ Area = 'DFW';           Item = 'Security policies (user)';    Value = $dfwSummary.SecurityPoliciesUser }
        [pscustomobject]@{ Area = 'DFW';           Item = 'DFW rules (total)';           Value = $dfwSummary.DfwRulesTotal }
        [pscustomobject]@{ Area = 'DFW';           Item = 'DFW rules (user)';            Value = $dfwSummary.DfwRulesUser }
        [pscustomobject]@{ Area = 'DFW';           Item = 'Groups (total)';              Value = $dfwSummary.GroupsTotal }
        [pscustomobject]@{ Area = 'DFW';           Item = 'Groups (user defined)';       Value = $dfwSummary.GroupsUserDefined }
        [pscustomobject]@{ Area = 'Gateway FW';    Item = 'Gateway policies';            Value = $dfwSummary.GatewayPolicies }
        [pscustomobject]@{ Area = 'Gateway FW';    Item = 'Gateway firewall rules';      Value = $dfwSummary.GatewayFirewallRules }
        [pscustomobject]@{ Area = 'Load Balancer'; Item = 'LB services';                 Value = @($lbServices).Count }
        [pscustomobject]@{ Area = 'Load Balancer'; Item = 'Virtual servers';             Value = @($lbVs).Count }
        [pscustomobject]@{ Area = 'Load Balancer'; Item = 'Pools';                       Value = @($lbPools).Count }
        [pscustomobject]@{ Area = 'VPN';           Item = 'VPN services';                Value = $vpn.Count }
        [pscustomobject]@{ Area = 'VPN';           Item = 'VPN sessions';                Value = ($vpn | Measure-Object Sessions -Sum).Sum }
        [pscustomobject]@{ Area = 'NAT';           Item = 'NAT rules';                   Value = ($nat | Measure-Object Rules -Sum).Sum }
        [pscustomobject]@{ Area = 'Groups';        Item = 'IP Set groups';               Value = @($securityGroups | Where-Object GroupKind -eq 'IP Set').Count }
        [pscustomobject]@{ Area = 'Groups';        Item = 'Dynamic groups';              Value = @($securityGroups | Where-Object GroupKind -eq 'Dynamic').Count }
        [pscustomobject]@{ Area = 'Load Balancer'; Item = 'Pool members (static)';       Value = @($lbPoolMemberRows | Where-Object MemberType -eq 'Static').Count }
        [pscustomobject]@{ Area = 'IPAM';          Item = 'IP pools';                    Value = @($ipPoolsRaw).Count }
        [pscustomobject]@{ Area = 'IPAM';          Item = 'IP blocks';                   Value = @($ipBlocks).Count }
        [pscustomobject]@{ Area = 'Report';        Item = 'Generated at';                Value = (Get-Date).ToString('yyyy-MM-dd HH:mm') }
    )

    # Sheets, in workbook order
    $sheets = [ordered]@{
        'Summary'         = $summaryRows
        'NSX Manager'     = @($nsxManagerInfo)
        'Manager Nodes'   = $managerNodes
        'vCenters'        = $vCenters
        'Clusters'        = $clusters
        'Transport Zones' = @($transportZones | ForEach-Object { [pscustomobject]@{ TransportZone = $_.display_name; Type = $_.tz_type; IsDefault = $_.is_default } })
        'Segments'        = @($segments | Select-Object Segment, Type, TransportZone, VlanIds, Subnets, ConnectedTo, AdminState, ConnectedVMs)
        'Segment VMs'     = $segmentVmRows
        'Edge Clusters'   = $edgeClusters
        'Tier-0'          = $tier0
        'Tier-1'          = $tier1
        'DFW Summary'     = @($dfwSummary)
        'DFW by Category' = $dfwByCategory
        'DFW Policies'    = $dfwPolicies
        'DFW Rules'       = $dfwRuleRows
        'GW FW by Gateway'= $gwFwByGateway
        'GW FW Rules'     = $gwFwRuleRows
        'Security Groups' = $securityGroups
        'Group Members'   = $groupMemberRows
        'Group Effective' = $(if ($IncludeEffectiveMembers) { $groupEffRows } else { @([pscustomobject]@{ Info = 'Run with -IncludeEffectiveMembers to list realized VMs/IPs per group' }) })
        'Load Balancers'  = $loadBalancers
        'LB Virtual Servers' = $lbVipRows
        'LB Pool Members' = $lbPoolMemberRows
        'VPN'             = $vpn
        'NAT Summary'     = $nat
        'NAT Rules'       = $natRuleRows
        'IP Pools'        = $ipPoolRows
        'IP Blocks'       = $ipBlocks
    }

    # ImportExcel module (installed for the current user if missing)
    $haveImportExcel = [bool](Get-Module -ListAvailable -Name ImportExcel)
    if (-not $haveImportExcel) {
        Write-Host "ImportExcel module not found, installing for current user..." -ForegroundColor Cyan
        try {
            if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
                Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
            }
            Install-Module -Name ImportExcel -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
            $haveImportExcel = $true
        }
        catch {
            Write-Warning "Unable to install ImportExcel ($($_.Exception.Message)). Falling back to CSV export."
        }
    }

    if ($haveImportExcel) {
        Import-Module ImportExcel
        $xlsx = "$prefix.xlsx"
        if (Test-Path $xlsx) { Remove-Item $xlsx -Force }
        foreach ($name in $sheets.Keys) {
            $data = @($sheets[$name] | Where-Object { $_ })
            if ($data.Count -eq 0) { $data = @([pscustomobject]@{ Info = 'No objects found / service not in use' }) }
            $tableName = 'T_' + ($name -replace '[^A-Za-z0-9]', '')
            # -NoNumberConversion '*': text values (IP addresses, versions, ports, CIDRs) are written as text.
            # Without it ImportExcel parses '10.1.1.5' as a number using the local culture (e.g. it-IT -> 10115).
            # Real numeric values (counts) are already [int] and remain numbers.
            $data | Export-Excel -Path $xlsx -WorksheetName $name -TableName $tableName -TableStyle Medium2 `
                                 -AutoSize -FreezeTopRow -BoldTopRow -NoNumberConversion '*'
        }
        Write-Host "`nExcel report: $xlsx" -ForegroundColor Green
    }
    else {
        foreach ($name in $sheets.Keys) {
            $data = @($sheets[$name] | Where-Object { $_ })
            if ($data.Count) {
                $data | Export-Csv -Path ("$prefix-{0}.csv" -f ($name -replace '[^A-Za-z0-9-]', '')) -NoTypeInformation -Encoding UTF8 -Delimiter ';'
            }
        }
        Write-Host "`nCSV files exported to $ExportPath" -ForegroundColor Green
    }

    if (-not $NoJson) {
        $report = [ordered]@{ GeneratedAt = (Get-Date).ToString('s') }
        foreach ($name in $sheets.Keys) { $report[($name -replace '[^A-Za-z0-9]', '')] = $sheets[$name] }
        $report | ConvertTo-Json -Depth 6 | Out-File "$prefix.json" -Encoding utf8
        Write-Host "JSON report:  $prefix.json" -ForegroundColor Green
    }
}

#endregion
