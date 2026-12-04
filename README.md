# WindowsPortOpen

A small web page on a Windows server that lets you add your IP address to a Windows Firewall allow list. RDP (and everything else) can then stay closed to the internet and open only to the addresses you allow.

![page](docs/page.png)

- Open the page, e.g. `https://ssm6.example.com:22912/k3v9q0w2m8x1c7z4b6n5`. The IP field is filled in with the address you're connecting from.
- Pick how long to allow it (**7 days** by default, or 30 days, 1 year or permanent), enter the password and press **Allow**.
- Your address is added to the firewall rule **`TRUSTED_IPS`**, which allows **all inbound traffic** (any protocol, any port) from the listed addresses.
- **Disallow** removes the address. Expired addresses are removed automatically.

It's a single `.exe` with no dependencies. It runs as a Windows service and keeps its config, state and log in the same folder.

## Install

On the server, open **PowerShell as Administrator** and paste:

```powershell
irm https://raw.githubusercontent.com/expofp/WindowsPortOpen/main/install.ps1 | iex
```

It asks for the page password, installs into `C:\WindowsPortOpen` and prints the page address and the certificate fingerprint. Paste the same line again later to **update** to the latest release; settings and trusted IPs are kept.

With options (port, path, password, folder, a specific version):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/expofp/WindowsPortOpen/main/install.ps1))) -Port 12321 -Path /jasl128sadbpaisdjbs
```

<details><summary>Manual install, without the script</summary>

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'   # needed on Server 2016
New-Item -ItemType Directory C:\WindowsPortOpen -Force | Out-Null
Invoke-WebRequest https://github.com/expofp/WindowsPortOpen/releases/latest/download/WindowsPortOpen.exe -OutFile C:\WindowsPortOpen\WindowsPortOpen.exe -UseBasicParsing
cd C:\WindowsPortOpen
.\WindowsPortOpen.exe install
```

</details>

`install` prints the page address. The page lives on a **random secret path** like `/k3v9q0w2m8x1c7z4b6n5`, and every other URL returns 404, so scanners can't find it. Bookmark the address or share it with your team. To choose the port or path yourself, use the options form above, or later run `.\WindowsPortOpen.exe install -port 12321 -path /jasl128sadbpaisdjbs` in `C:\WindowsPortOpen`.

`install` does the following:

1. writes `config.json` (port, secret path, password hash) and creates a self-signed HTTPS certificate;
2. limits the folder to Administrators and SYSTEM (the service runs as SYSTEM from it);
3. creates the firewall rule `WindowsPortOpen-HTTP`, which opens the page's port to everyone;
4. creates the firewall rule `TRUSTED_IPS` (disabled while the list is empty);
5. installs and starts the service `WindowsPortOpen` (starts automatically, restarts on failure).

If the server is in a cloud (AWS security group, Azure NSG, etc.), allow the page port there too.

### Close RDP to everyone else

Until you do this, RDP is still open to everyone through Windows' built-in *Remote Desktop* rules.

1. Open the page from your computer and press **Allow**.
2. On the server:

   ```powershell
   .\WindowsPortOpen.exe rdp-lockdown
   ```

   This adds the IPs that are connected over RDP right now (so you can't lock yourself out). It then checks that Windows Firewall is on and blocks inbound connections by default. Finally it disables every enabled inbound rule that allows the RDP port from **any** address. It shows what it will do and asks for confirmation.

To undo: `.\WindowsPortOpen.exe rdp-restore` re-enables exactly the rules it disabled.

> Windows Firewall has no "block everyone except" rule: a block rule beats any allow rule. Protection comes from the default inbound **Block** plus having no rule that allows RDP from anywhere. `TRUSTED_IPS` is the only way in.

## Files

All next to the `.exe` (e.g. `C:\WindowsPortOpen`):

| File | What |
|---|---|
| `WindowsPortOpen.log` | Start/stop, every allow/disallow/expiry, failed passwords, firewall errors. Rotates to `.log.1` at 10 MB. |
| `config.json` | Settings, see below. |
| `state.json` | Trusted addresses with expiry times. The service rewrites the firewall rule from this. |
| `cert.pem`, `key.pem` | Self-signed HTTPS certificate (10 years). Delete both and restart the service to make a new one. |

```powershell
Get-Content C:\WindowsPortOpen\WindowsPortOpen.log -Tail 30 -Wait
```

## Configuration

`config.json`:

```json
{
  "port": 22912,
  "path": "/k3v9q0w2m8x1c7z4b6n5",
  "https": true,
  "password_hash": "pbkdf2-sha256$...",
  "rule_name": "TRUSTED_IPS",
  "default_expiry": "7d",
  "max_failures": 5,
  "lockout_minutes": 15
}
```

| Key | Meaning |
|---|---|
| `port` | Port of the web page. |
| `path` | URL path of the page. Any other path returns 404. Generated at random on a fresh install; `/` serves the page at the root. |
| `https` | `true` (default): HTTPS with the self-signed certificate; plain `http://` requests on the same port are redirected to `https://`. `false`: plain HTTP only. |
| `password_hash` | Set it with `install` or `passwd`, not by hand. |
| `rule_name` | Name of the firewall rule holding the trusted IPs. |
| `default_expiry` | Preselected choice on the page: `7d`, `30d`, `1y` or `permanent`. |
| `max_failures`, `lockout_minutes` | After this many wrong passwords from one IP, that IP is refused for this long. |

After editing, run `Restart-Service WindowsPortOpen`. Or rerun `install` with new values: `.\WindowsPortOpen.exe install -port 12321 -path /jasl128sadbpaisdjbs` (`-path random` picks a new random path). The firewall rule for the page follows the port. `list` shows the current page address.

## Commands

```
WindowsPortOpen.exe install [-port N] [-path P] [-password P]
                                                     install/update and start the service
WindowsPortOpen.exe uninstall [-remove-rules]         remove the service
WindowsPortOpen.exe passwd [-password P]              change the page password
WindowsPortOpen.exe rdp-lockdown [-yes]               close public RDP
WindowsPortOpen.exe rdp-restore                       undo rdp-lockdown
WindowsPortOpen.exe list                              show trusted addresses
WindowsPortOpen.exe allow 1.2.3.4 [-expiry 30d]       add/renew from the server itself
WindowsPortOpen.exe deny 1.2.3.4                      remove
WindowsPortOpen.exe run                               run in the console (debugging)
WindowsPortOpen.exe version
```

`allow`, `deny`, `passwd` and `rdp-*` stop the service for a moment while they change its files, then start it again.

## How the `TRUSTED_IPS` rule is managed

- It's a single inbound **Allow** rule, any protocol, any port, all profiles. Its remote addresses are the trusted list.
- `state.json` is the source of truth. **Don't edit the rule's addresses by hand**: the service overwrites them. Use the page or `allow`/`deny`.
- When the list becomes empty, the rule is **disabled**. An empty address list would mean "any address".
- If a rule with this name already exists when the service starts, its addresses are imported as permanent entries, so nothing you already had is lost.
- Accepted input: one IP address, or a range no wider than /24 (IPv4) or /48 (IPv6). `0.0.0.0/0`, loopback and the like are refused.

## Security notes

- The page uses **HTTPS with a self-signed certificate**, so the password and the secret path are encrypted on the network. The browser warns the first time ("connection is not private"): click *Advanced → Proceed*. To make sure you're talking to your server and not to someone intercepting the connection, compare the certificate's SHA-256 fingerprint in the browser with the one `install` printed (it's also in the log at every start).
- Use a password made only for this tool. RDP itself still requires a Windows login.
- Only a salted PBKDF2 hash of the password is stored.
- Wrong passwords are rate-limited per IP (5 attempts, then a 15-minute lockout by default) and logged.
- The page sits on a secret path, and every other URL returns 404. This hides it from scanners.
- The page sends strict security headers.

## Troubleshooting

- **Locked out of RDP:** open the page from where you are and allow your current IP. If the page is unreachable too, use the cloud console / out-of-band access and run `rdp-restore` or `allow <ip>`.
- **The page doesn't open:** check the service (`Get-Service WindowsPortOpen`), the log, and the cloud firewall for the page port.
- **"Could not update the firewall"** on the page: the error is in the log. The service retries every minute.

## Uninstall

```powershell
cd C:\WindowsPortOpen
.\WindowsPortOpen.exe uninstall                  # keeps TRUSTED_IPS so trusted IPs keep access
.\WindowsPortOpen.exe uninstall -remove-rules    # also re-enables RDP rules and deletes TRUSTED_IPS
```

Then delete the folder.

## Update

Paste the install line again:

```powershell
irm https://raw.githubusercontent.com/expofp/WindowsPortOpen/main/install.ps1 | iex
```

## Development

Requires Go (see `go.mod`).

```sh
go test ./...
GOOS=windows GOARCH=amd64 go build -o WindowsPortOpen.exe .   # build for Windows from any OS
```

To try the page on macOS/Linux, run it against a fake firewall that only logs:

```sh
go build -o wpo . && mkdir -p dev
WPO_DIR=dev ./wpo passwd -password test1234
WPO_DIR=dev ./wpo run          # prints the address, https://localhost:22912/<random path>
```

CI runs the unit tests. It also runs `scripts/integration-test.ps1` on a Windows runner, which installs the real service, uses the page and checks the real firewall rule. After each release, the one-line installer is tested in Windows PowerShell 5.1 against the published download.

**Releasing:** push a tag (`git tag v1.0.0 && git push origin v1.0.0`). The release workflow builds `WindowsPortOpen.exe` (amd64 and arm64) and attaches it to a GitHub release, which is the download link used above.
