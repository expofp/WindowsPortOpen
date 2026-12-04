# WindowsPortOpen installer / updater. In PowerShell run as Administrator:
#
#   irm https://raw.githubusercontent.com/expofp/WindowsPortOpen/main/install.ps1 | iex
#
# With options:
#
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/expofp/WindowsPortOpen/main/install.ps1))) -Port 12321 -Path /jasl128sadbpaisdjbs
#
# Run it again to update to the latest release (settings and trusted IPs are kept).
param(
  [string]$Dir = 'C:\WindowsPortOpen',
  [int]$Port = 0,
  [string]$Path = '',
  [string]$Password = '',
  [string]$Version = 'latest'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is very slow on PowerShell 5.1 otherwise

function Install-WindowsPortOpen {
  $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run PowerShell as Administrator, then paste the command again.'
  }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  $repo = 'https://github.com/expofp/WindowsPortOpen/releases'
  if ($Version -eq 'latest') { $base = "$repo/latest/download" } else { $base = "$repo/download/$Version" }
  $asset = 'WindowsPortOpen.exe'
  if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $asset = 'WindowsPortOpen-arm64.exe' }

  $tmp = Join-Path $env:TEMP ('WindowsPortOpen-' + [guid]::NewGuid())
  New-Item -ItemType Directory $tmp | Out-Null
  try {
    Write-Host "Downloading $asset ($Version)..."
    Invoke-WebRequest "$base/$asset" -OutFile "$tmp\$asset" -UseBasicParsing
    Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile "$tmp\SHA256SUMS.txt" -UseBasicParsing
    $line = Get-Content "$tmp\SHA256SUMS.txt" | Where-Object { $_ -match ('\s\*?' + [regex]::Escape($asset) + '$') } | Select-Object -First 1
    if (-not $line) { throw "SHA256SUMS.txt has no entry for $asset" }
    $expected = ($line -split '\s+')[0].ToLower()
    $actual = (Get-FileHash "$tmp\$asset" -Algorithm SHA256).Hash.ToLower()
    if ($expected -ne $actual) { throw "Checksum mismatch for $asset (expected $expected, got $actual)" }
    Write-Host 'Checksum OK.'

    $svc = Get-Service WindowsPortOpen -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Stopped') {
      Write-Host 'Stopping the running service for the update...'
      Stop-Service WindowsPortOpen -Force
      $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    New-Item -ItemType Directory $Dir -Force | Out-Null
    $exe = Join-Path $Dir 'WindowsPortOpen.exe'
    Copy-Item "$tmp\$asset" $exe -Force   # copy (not move) so the file inherits the folder's permissions
  } finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  }

  $a = @('install')
  if ($Port) { $a += @('-port', $Port) }
  if ($Path) { $a += @('-path', $Path) }
  if ($Password) { $a += @('-password', $Password) }
  & $exe @a
  if ($LASTEXITCODE -ne 0) { throw "WindowsPortOpen.exe install failed (exit code $LASTEXITCODE); see $Dir\WindowsPortOpen.log" }
}

try {
  Install-WindowsPortOpen
} catch {
  Write-Host ('ERROR: ' + $_.Exception.Message) -ForegroundColor Red
}
