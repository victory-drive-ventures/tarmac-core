<#
.SYNOPSIS
  Probes this Windows machine (RAM, SSD free space, GPU) and writes
  state/device-profile.json for the zero-compute model router.

.DESCRIPTION
  Read-only: queries CIM, never installs or starts anything, never touches the
  network. The tier comes from packages/runtime-router/config/models.manifest.json.
  tier_4_vpc is never chosen by a probe; an operator sets enterprise_vpc by hand.
  The WebGPU half of the profile comes from webgpu-probe.ts in the browser.
#>
[CmdletBinding()]
param(
	[string]$Root = '',
	[string]$Drive = $env:SystemDrive,
	# Where to write the profile (default: <Root>/state/device-profile.json).
	[string]$OutFile = ''
)
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }

$manifestPath = Join-Path $Root 'packages/runtime-router/config/models.manifest.json'
$manifest = Get-Content -Raw -Path $manifestPath | ConvertFrom-Json

$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)

$disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$Drive'"
$ssdFreeGb = [math]::Round($disk.FreeSpace / 1GB, 1)
$ssdTotalGb = [math]::Round($disk.Size / 1GB, 1)

$gpus = @(Get-CimInstance -ClassName Win32_VideoController | Where-Object { $_.Name })
$gpu = $gpus | Sort-Object -Property AdapterRAM -Descending | Select-Object -First 1
$gpuName = if ($gpu) { [string]$gpu.Name } else { 'none' }
# AdapterRAM is a 32-bit field and saturates at 4 GB; treat it as a floor only.
$vramGb = if ($gpu -and $gpu.AdapterRAM) { [math]::Round([uint64]$gpu.AdapterRAM / 1GB, 1) } else { $null }
$backend = if ($gpuName -match 'NVIDIA') { 'cuda' } elseif ($gpuName -match 'AMD|Radeon|Intel|Arc') { 'vulkan' } else { 'cpu' }

$mem = [math]::Max($ramGb, [double]($(if ($vramGb) { $vramGb } else { 0 })))
$tier = if ($mem -ge $manifest.tiers.tier_3_pro.min_ram_gb) { 'tier_3_pro' }
	elseif ($mem -ge $manifest.tiers.tier_2_mid.min_ram_gb) { 'tier_2_mid' }
	else { 'tier_1_edge' }

$floor = $manifest.tiers.tier_1_edge.min_ssd_free_gb
$warnings = @()
if ($ssdFreeGb -lt $floor) { $warnings += "SSD free space $ssdFreeGb GB is below the $floor GB floor; the router will refuse every model." }

$port = $manifest.loopback.allowed_ports[0]
$serverFlags = @('--host', '127.0.0.1', '--port', "$port", '--cache-type-k', 'q8_0', '--no-webui')
switch ($backend) {
	'cuda'   { $serverFlags += @('--n-gpu-layers', 'all', '--flash-attn', 'on') }
	'vulkan' { $serverFlags += @('--n-gpu-layers', 'all', '--flash-attn', 'auto') }
	default  { }
}

$deviceProfile = [ordered]@{
	generated_at = (Get-Date).ToUniversalTime().ToString('o')
	os = 'windows'
	ram_gb = $ramGb
	safe_headroom_gb = [math]::Round($ramGb * $manifest.safe_headroom_ratio, 1)
	ssd_total_gb = $ssdTotalGb
	ssd_free_gb = $ssdFreeGb
	gpu = [ordered]@{ name = $gpuName; vram_gb = $vramGb; backend = $backend; onnx_execution_provider = 'DmlExecutionProvider' }
	webgpu = $null
	tier = $tier
	enterprise_vpc = $false
	loopback = [ordered]@{
		host = '127.0.0.1'
		port = $port
		trust_remote_code = $false
		llama_server_flags = $serverFlags
	}
	warnings = $warnings
}

$out = if ($OutFile) { $OutFile } else { Join-Path (Join-Path $Root 'state') 'device-profile.json' }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $out) | Out-Null
# UTF-8 without a BOM, so JSON.parse and jq read it as-is.
[System.IO.File]::WriteAllText($out, ($deviceProfile | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
Write-Output "Wrote $out (tier $tier, RAM $ramGb GB, SSD free $ssdFreeGb GB, GPU $gpuName / $backend)"
