# End-to-end test on a real Windows machine (used by CI on windows-latest).
# Installs the service, drives the web page, checks the real firewall rule,
# then uninstalls. Run elevated.
param([Parameter(Mandatory)][string]$Exe)
$ErrorActionPreference = 'Stop'
$pw = 'integration-test-pw'
$url = $null   # set after install: https://127.0.0.1:22912/<random path>
$failed = $false

function Check($cond, $msg) {
  if ($cond) { Write-Host "ok   $msg" } else { Write-Host "FAIL $msg"; $script:failed = $true }
}
function Post($fields) {
  Invoke-WebRequest $url -Method Post -Body $fields -SkipHttpErrorCheck -SkipCertificateCheck -UseBasicParsing
}
function RuleAddrs { (Get-NetFirewallRule -Name TRUSTED_IPS | Get-NetFirewallAddressFilter).RemoteAddress }

try {
  & $Exe install -password $pw
  Check ($LASTEXITCODE -eq 0) 'install exit code'
  Check ((Get-Service WindowsPortOpen).Status -eq 'Running') 'service is running'
  $path = (Get-Content (Join-Path (Split-Path $Exe) 'config.json') -Raw | ConvertFrom-Json).path
  Check ($path -match '^/[a-z0-9]{20}$') "fresh install got a random path ($path)"
  $url = "https://127.0.0.1:22912$path"
  Check ((Invoke-WebRequest 'https://127.0.0.1:22912/' -SkipHttpErrorCheck -SkipCertificateCheck -UseBasicParsing).StatusCode -eq 404) '/ returns 404'
  Check (Test-Path (Join-Path (Split-Path $Exe) 'cert.pem')) 'self-signed certificate created'
  $req = [Net.HttpWebRequest]::Create("http://127.0.0.1:22912$path"); $req.AllowAutoRedirect = $false
  $resp = $req.GetResponse(); $code = [int]$resp.StatusCode; $loc = $resp.Headers['Location']; $resp.Close()
  Check ($code -eq 302 -and $loc -eq $url) "plain http redirects to https ($code $loc)"
  Check ((Get-NetFirewallRule -Name WindowsPortOpen-HTTP | Get-NetFirewallPortFilter).LocalPort -eq '22912') 'listener rule opens TCP 22912'
  Check ((Get-NetFirewallRule -Name TRUSTED_IPS).Enabled -eq 'False') 'empty trusted list: rule disabled'

  $r = Invoke-WebRequest $url -SkipCertificateCheck -UseBasicParsing
  Check ($r.StatusCode -eq 200 -and $r.Content -match 'value="127.0.0.1"') 'page served, address prefilled'

  $r = Post @{ address = '203.0.113.7'; expiry = '7d'; password = 'wrong'; action = 'allow' }
  Check ($r.StatusCode -eq 403) 'wrong password rejected'

  $r = Post @{ address = '203.0.113.7'; expiry = '7d'; password = $pw; action = 'allow' }
  Check ($r.StatusCode -eq 200) "allow 203.0.113.7 ($($r.StatusCode))"
  $r = Post @{ address = '198.51.100.0/24'; expiry = 'permanent'; password = $pw; action = 'allow' }
  Check ($r.StatusCode -eq 200) "allow 198.51.100.0/24 ($($r.StatusCode))"
  $addrs = RuleAddrs
  Write-Host "     rule addresses: $($addrs -join ', ')"
  Check ((Get-NetFirewallRule -Name TRUSTED_IPS).Enabled -eq 'True') 'rule enabled'
  Check ($addrs -contains '203.0.113.7') 'rule has 203.0.113.7'
  Check (($addrs -contains '198.51.100.0/255.255.255.0') -or ($addrs -contains '198.51.100.0/24')) 'rule has 198.51.100.0/24'
  Check ((Get-NetFirewallRule -Name TRUSTED_IPS | Get-NetFirewallPortFilter).Protocol -eq 'Any') 'rule covers all protocols'

  $fp1 = Get-FileHash (Join-Path (Split-Path $Exe) 'cert.pem')
  Restart-Service WindowsPortOpen
  Start-Sleep -Seconds 3
  Check ((Get-FileHash (Join-Path (Split-Path $Exe) 'cert.pem')).Hash -eq $fp1.Hash) 'certificate kept across restarts'
  Check ((Invoke-WebRequest $url -SkipCertificateCheck -UseBasicParsing).StatusCode -eq 200) 'https works after restart'
  Check ((RuleAddrs) -contains '203.0.113.7') 'state survives a service restart'

  & $Exe deny 203.0.113.7
  Check ($LASTEXITCODE -eq 0 -and -not ((RuleAddrs) -contains '203.0.113.7')) 'CLI deny removes the address'
  Check ((Get-Service WindowsPortOpen).Status -eq 'Running') 'service running again after CLI change'

  $r = Post @{ address = '198.51.100.0/24'; expiry = '7d'; password = $pw; action = 'disallow' }
  Check ($r.StatusCode -eq 200) 'disallow last address'
  Check ((Get-NetFirewallRule -Name TRUSTED_IPS).Enabled -eq 'False') 'rule disabled when list is empty'

  & $Exe list
} finally {
  & $Exe uninstall -remove-rules
  Check (-not (Get-Service WindowsPortOpen -ErrorAction SilentlyContinue)) 'service removed'
  Check (-not (Get-NetFirewallRule -Name TRUSTED_IPS -ErrorAction SilentlyContinue)) 'TRUSTED_IPS removed'
  Check (-not (Get-NetFirewallRule -Name WindowsPortOpen-HTTP -ErrorAction SilentlyContinue)) 'listener rule removed'
  Write-Host '--- WindowsPortOpen.log ---'
  Get-Content (Join-Path (Split-Path $Exe) 'WindowsPortOpen.log')
}
if ($failed) { exit 1 }
