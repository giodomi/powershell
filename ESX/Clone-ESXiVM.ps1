<#
.SYNOPSIS
    Clones a VM on a standalone ESXi host (no vCenter required).

.DESCRIPTION
    Standalone ESXi does not expose the CloneVM_Task API, so New-VM -VM fails.
    This script works around it:
      1. Creates a folder for the clone on the target datastore
      2. Copies every virtual disk with Copy-HardDisk (VirtualDiskManager),
         which also consolidates snapshot chains into a single disk
      3. Downloads the source .vmx and rewrites it for the clone
         (display name, disk paths, nvram, MAC/UUID reset)
      4. Uploads the .vmx and registers the new VM
    If the connection target turns out to be vCenter, it uses a regular New-VM -VM clone.

.EXAMPLE
    .\Clone-EsxiVM.ps1 -EsxiHost esx01.lab.local -SourceVM "tmpl-win2022" -CloneName "app01" -PowerOn

.EXAMPLE
    $cred = Get-Credential root
    .\Clone-EsxiVM.ps1 -EsxiHost 192.168.1.50 -Credential $cred -SourceVM web01 -CloneName web02 `
        -TargetDatastore datastore2 -DiskFormat Thick
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $EsxiHost,
    [Parameter()]          [pscredential] $Credential,
    [Parameter(Mandatory)] [string] $SourceVM,
    [Parameter(Mandatory)] [string] $CloneName,
    [Parameter()]          [string] $TargetDatastore,          # default: datastore of the source .vmx
    [Parameter()] [ValidateSet('Thin','Thick','EagerZeroedThick')]
                           [string] $DiskFormat = 'Thin',
    [Parameter()]          [switch] $PowerOn
)

$ErrorActionPreference = 'Stop'

# ---------- Prerequisites ----------
if (-not (Get-Module -ListAvailable -Name VMware.VimAutomation.Core)) {
    throw "VMware PowerCLI is not installed. Run: Install-Module VMware.PowerCLI -Scope CurrentUser"
}
Import-Module VMware.VimAutomation.Core | Out-Null
Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -ParticipateInCEIP $false `
    -Scope Session -Confirm:$false | Out-Null

if (-not $Credential) { $Credential = Get-Credential -Message "Credentials for $EsxiHost" -UserName 'root' }

$server  = $null
$tempDir = $null
$drives  = @()

try {
    Write-Host "Connecting to $EsxiHost..." -ForegroundColor Cyan
    $server = Connect-VIServer -Server $EsxiHost -Credential $Credential

    $vm = Get-VM -Name $SourceVM -Server $server
    if (Get-VM -Name $CloneName -Server $server -ErrorAction SilentlyContinue) {
        throw "A VM named '$CloneName' already exists."
    }
    $vmHost = $vm.VMHost

    # Parse "[datastore] folder/vm.vmx"
    $vmxPath = $vm.ExtensionData.Config.Files.VmPathName
    if ($vmxPath -notmatch '^\[(?<ds>[^\]]+)\]\s*(?<rel>.+)$') { throw "Cannot parse VMX path '$vmxPath'." }
    $srcDsName = $Matches.ds
    $srcVmxRel = $Matches.rel
    $srcFolder = Split-Path $srcVmxRel -Parent
    if (-not $TargetDatastore) { $TargetDatastore = $srcDsName }

    $srcDs = Get-Datastore -Name $srcDsName       -Server $server
    $dstDs = Get-Datastore -Name $TargetDatastore -Server $server

    # ---------- vCenter shortcut ----------
    if ($server.ProductLine -eq 'vpx') {
        Write-Host "Connected to vCenter: using native clone." -ForegroundColor Yellow
        $clone = New-VM -VM $vm -Name $CloneName -VMHost $vmHost -Datastore $dstDs `
                        -DiskStorageFormat $DiskFormat -Server $server
        if ($PowerOn) { Start-VM -VM $clone | Out-Null }
        Write-Host "Clone '$CloneName' created." -ForegroundColor Green
        return
    }

    # ---------- Standalone ESXi path ----------
    if ($vm.PowerState -ne 'PoweredOff') {
        throw "Source VM '$SourceVM' is $($vm.PowerState). Power it off first: disks can't be copied consistently while it runs."
    }
    if (Get-Snapshot -VM $vm -ErrorAction SilentlyContinue) {
        Write-Warning "Source VM has snapshots: the clone gets the current state, consolidated, without snapshots."
    }

    # Datastore drives
    New-PSDrive -Name srcds -PSProvider VimDatastore -Root '\' -Location $srcDs | Out-Null; $drives += 'srcds'
    New-PSDrive -Name dstds -PSProvider VimDatastore -Root '\' -Location $dstDs | Out-Null; $drives += 'dstds'

    if (Test-Path "dstds:\$CloneName") { throw "Folder '$CloneName' already exists on datastore '$TargetDatastore'." }
    Write-Host "Creating folder [$TargetDatastore] $CloneName" -ForegroundColor Cyan
    New-Item -Path "dstds:\$CloneName" -ItemType Directory | Out-Null

    # ---------- Copy disks ----------
    $diskMap = @{}   # old vmdk leaf name -> new vmdk leaf name
    $i = 0
    foreach ($hd in Get-HardDisk -VM $vm) {
        $oldLeaf = ($hd.Filename -split '/')[-1]
        $newLeaf = if ($i -eq 0) { "$CloneName.vmdk" } else { "${CloneName}_$i.vmdk" }
        $dest    = "[$TargetDatastore] $CloneName/$newLeaf"

        Write-Host ("Copying {0} ({1:N1} GB) -> {2} [{3}]" -f $hd.Name, $hd.CapacityGB, $dest, $DiskFormat) -ForegroundColor Cyan
        Copy-HardDisk -HardDisk $hd -DestinationPath $dest -DestinationStorageFormat $DiskFormat | Out-Null

        $diskMap[$oldLeaf] = $newLeaf
        $i++
    }

    # ---------- Build the new VMX ----------
    $tempDir = Join-Path ([IO.Path]::GetTempPath()) ("vmclone_" + [guid]::NewGuid())
    New-Item -Path $tempDir -ItemType Directory | Out-Null
    $localVmx = Join-Path $tempDir "$CloneName.vmx"

    Copy-DatastoreItem -Item "srcds:\$($srcVmxRel -replace '/','\')" -Destination $localVmx

    $dropPatterns = @(
        '^uuid\.bios\s*=', '^uuid\.location\s*=', '^vc\.uuid\s*=',
        '^sched\.swap\.derivedName\s*=', '^ethernet\d+\.generatedAddress\s*=',
        '^ethernet\d+\.generatedAddressOffset\s*=', '^uuid\.action\s*=',
        '^migrate\.hostLog\s*=', '^checkpoint\.vmState\s*='
    )

    $staticMac = $false
    $newLines = foreach ($line in [IO.File]::ReadAllLines($localVmx)) {
        if ($dropPatterns | Where-Object { $line -match $_ }) { continue }

        if ($line -match '^displayName\s*=')  { "displayName = `"$CloneName`""; continue }
        if ($line -match '^nvram\s*=')        { "nvram = `"$CloneName.nvram`""; continue }
        if ($line -match '^extendedConfigFile\s*=') { "extendedConfigFile = `"$CloneName.vmxf`""; continue }
        if ($line -match '^ethernet\d+\.addressType\s*=\s*"static"') { $staticMac = $true }

        # Disk references: "scsi0:0.fileName = "vm.vmdk"" (relative or /vmfs/volumes/... absolute)
        if ($line -match '^(?<key>[\w:]+\.fileName)\s*=\s*"(?<val>[^"]+\.vmdk)"') {
            $leaf = ($Matches.val -split '/')[-1]
            if ($diskMap.ContainsKey($leaf)) { "$($Matches.key) = `"$($diskMap[$leaf])`""; continue }
        }
        $line
    }
    # Tell ESXi to generate a new BIOS UUID / MAC instead of asking "moved or copied?"
    $newLines += 'uuid.action = "create"'

    if ($staticMac) { Write-Warning "Source uses a static MAC address: the clone keeps it. Change it before connecting both VMs to the same network." }

    # ESXi wants UTF-8 without BOM and LF line endings
    [IO.File]::WriteAllText($localVmx, (($newLines -join "`n") + "`n"), (New-Object Text.UTF8Encoding $false))

    Copy-DatastoreItem -Item $localVmx -Destination "dstds:\$CloneName\"

    # NVRAM (keeps EFI boot entries); optional, ESXi recreates it if missing
    $srcNvram = "srcds:\$srcFolder\$([IO.Path]::GetFileNameWithoutExtension($srcVmxRel)).nvram"
    if (Test-Path $srcNvram) {
        $localNvram = Join-Path $tempDir "$CloneName.nvram"
        Copy-DatastoreItem -Item $srcNvram -Destination $localNvram
        Copy-DatastoreItem -Item $localNvram -Destination "dstds:\$CloneName\"
    }

    # ---------- Register ----------
    Write-Host "Registering $CloneName..." -ForegroundColor Cyan
    $clone = New-VM -VMFilePath "[$TargetDatastore] $CloneName/$CloneName.vmx" -Name $CloneName `
                    -VMHost $vmHost -Server $server

    if ($PowerOn) {
        Start-VM -VM $clone -RunAsync | Out-Null
        Start-Sleep -Seconds 3
        # Safety net in case the "moved/copied" question appears anyway
        Get-VMQuestion -VM $clone -ErrorAction SilentlyContinue |
            Set-VMQuestion -Option 'button.uuid.copyTheVM' -Confirm:$false -ErrorAction SilentlyContinue
    }

    Write-Host "Clone '$CloneName' created on [$TargetDatastore]." -ForegroundColor Green
    $clone | Select-Object Name, PowerState, NumCpu, MemoryGB,
        @{N='Disks';E={(Get-HardDisk -VM $_).Filename -join ', '}}
}
catch {
    Write-Error "Clone failed: $($_.Exception.Message)"
    exit 1
}
finally {
    foreach ($d in $drives) { Remove-PSDrive -Name $d -ErrorAction SilentlyContinue }
    if ($tempDir -and (Test-Path $tempDir)) { Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($server) { Disconnect-VIServer -Server $server -Confirm:$false -ErrorAction SilentlyContinue }
}
