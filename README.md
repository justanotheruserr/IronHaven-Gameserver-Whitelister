# IronHaven Gameserver Whitelister

IronHaven Gameserver Whitelister is a small self-hosted web application for Windows game servers. A player completes a custom CAPTCHA then the application temporarily allows the connecting IP through Windows Firewall for your configured game ports.

The public gateway and admin console use plain HTML, CSS and JavaScript. Server data is stored in a local SQLite database at `data/whitelister.db`.

## Features

- IP-based Windows Firewall whitelisting
- Custom five-digit segmented PNG CAPTCHA
- Single-use challenges with short expiry and attempt limits
- Automatic firewall rule expiry
- Individual whitelist revocation
- Guarded clear-all whitelist control
- Whitelister enable and disable control
- Exact IPv4 and IPv6 blacklist with automatic active-route revocation
- Searchable Windows Firewall log analyzer with plain-language summaries
- Log filters for port, IP address, application and verdict
- Editable server name, status, headline, body, footer, logo and accent color
- Configurable whitelist duration, game ports, protocols and capacity
- Request pause control
- SQLite audit history
- Rate-limited admin authentication
- Server-side sessions with CSRF protection
- Safe dry-run mode for testing

## Requirements

- Windows 10, Windows 11 or Windows Server 2019 and newer
- Node.js 22.13 or newer
- Administrator access when live firewall mode is enabled
- A game server listening on the ports you plan to configure
- HTTPS through a trusted reverse proxy for an internet-facing installation

## Install

Open PowerShell and run:

```powershell
git clone https://github.com/justanotheruserr/IronHaven-Gameserver-Whitelister.git
Set-Location "IronHaven-Gameserver-Whitelister"
npm.cmd install
Copy-Item .env.example .env
notepad .env
```

Replace the sample secrets in `.env` before starting the application.

Generate a strong CAPTCHA secret with Node.js:

```powershell
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Use a separate strong password for `ADMIN_PASSWORD`.

## Configure

The `.env` file supports these settings:

| Setting | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8787` | Local HTTP port used by the web server |
| `FIREWALL_MODE` | `dry-run` | Use `dry-run` for testing or `live` for Windows Firewall changes |
| `FIREWALL_LOG_SOURCE` | `auto` | Prefer Security events then fall back to the text log. Use `eventlog` or `file` to force one source |
| `FIREWALL_LOG_PATH` | Windows firewall log | Text log location used in file mode or as the automatic fallback |
| `FIREWALL_LOG_MAX_EVENTS` | `2500` | Maximum recent Security events loaded per analyzer refresh |
| `FIREWALL_LOG_HOURS` | `24` | Security event lookback period in hours |
| `FIREWALL_LOG_MAX_BYTES` | `8388608` | Maximum number of bytes read from the end of the text log |
| `TRUST_PROXY` | `false` | Trust one directly connected reverse proxy for the client IP |
| `ADMIN_USERNAME` | `admin` | Username created during the first database setup |
| `ADMIN_PASSWORD` | sample value | Password created during the first database setup |
| `CAPTCHA_SECRET` | sample value | Secret used to bind and hash CAPTCHA challenges |

Example:

```dotenv
PORT=8787
FIREWALL_MODE=dry-run
FIREWALL_LOG_SOURCE=auto
FIREWALL_LOG_PATH=C:\Windows\System32\LogFiles\Firewall\pfirewall.log
FIREWALL_LOG_MAX_EVENTS=2500
FIREWALL_LOG_HOURS=24
FIREWALL_LOG_MAX_BYTES=8388608
TRUST_PROXY=false
ADMIN_USERNAME=admin
ADMIN_PASSWORD=use-a-long-unique-password-here
CAPTCHA_SECRET=use-a-different-random-64-character-value-here
```

The admin username and password from `.env` are used only when the first administrator account is created. Change an existing administrator password from the admin console.

If `ADMIN_PASSWORD` is omitted during the first start the application generates a password in `data/initial-admin.txt`. Sign in with it then change the password and delete that file.

## First start in dry-run mode

Keep `FIREWALL_MODE=dry-run` for the first test. Dry-run mode creates database records without changing Windows Firewall.

Start the application:

```powershell
npm.cmd start
```

Open these pages:

- Public gateway: `http://localhost:8787`
- Admin console: `http://localhost:8787/admin`

Complete one whitelist request. Confirm that it appears under Whitelist records in the admin console. Test individual revocation and the clear-all control.

## Enable live Windows Firewall access

1. Stop the application.
2. Set `FIREWALL_MODE=live` in `.env`.
3. Open PowerShell as Administrator.
4. Start Gatekeeper with the supplied script:

```powershell
PowerShell -ExecutionPolicy Bypass -File .\scripts\start-gatekeeper.ps1
```

Live mode creates inbound rules with names such as:

```text
Gatekeeper-a1b2c3d4-e5f-TCP
Gatekeeper-a1b2c3d4-e5f-UDP
```

Each rule allows only the detected player IP and configured local game ports. Expiry, individual revoke and clear-all remove the matching rules.

## Enable firewall log analysis

Run the supplied setup script once from Administrator PowerShell:

```powershell
PowerShell -ExecutionPolicy Bypass -File .\scripts\enable-firewall-logging.ps1
```

The script enables:

- Allowed and blocked traffic in the standard Windows Firewall text log
- Windows Security events for Filtering Platform connections and packet drops

Restart Gatekeeper after enabling the logs. Open **Firewall logs** in the admin console to search recent events by either source or destination IP, either port, application name, keyword and allow or block verdict.

Automatic source mode prefers Windows Security events because they include the responsible application. It falls back to `pfirewall.log` when Security events are unavailable. The standard text log usually does not record application names so application filtering is most useful with the Security event source.

Gatekeeper limits each query by event count, time range and text-log bytes. Adjust the `FIREWALL_LOG_*` settings if your server has more traffic. Large values can make each analyzer refresh slower.

## Configure the landing page and game rules

Sign in at `/admin` then use:

- **Landing page** to edit the server name, online status, headline, body, footer, accent color and logo
- **Network settings** to edit the whitelist duration, game ports, protocols, active-route capacity and request availability
- **Whitelist records** to inspect or revoke player IPs
- **IP blacklist** to block an exact IPv4 or IPv6 address and revoke its current route
- **Firewall logs** to understand allowed or blocked traffic and search it by port, IP or application
- **Security** to change the admin password and inspect recent audit events

Port values can be individual ports or ranges:

```text
25565
25565,25566
27015-27020
25565,27015-27020
```

Protocols can be TCP, UDP or both.

Changes to game ports and protocols apply to new firewall rules. Existing rules keep the values they had when they were created.

## Allow access to the web gateway

If other computers must connect directly to port 8787 create a separate Windows Firewall rule from Administrator PowerShell:

```powershell
New-NetFirewallRule -DisplayName "IronHaven Whitelister Web" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8787
```

Restrict that rule to the appropriate network profile or proxy address when possible. Do not expose the Node.js port directly to the internet without HTTPS.

## Reverse proxy and real client IPs

Use IIS, Caddy, nginx or another trusted reverse proxy for HTTPS. Leave `TRUST_PROXY=false` unless exactly one trusted proxy connects directly to Gatekeeper.

When using one proxy:

1. Make the Node.js port reachable only by that proxy.
2. Configure the proxy to replace the `X-Forwarded-For` header.
3. Set `TRUST_PROXY=true`.
4. Restart Gatekeeper.
5. Confirm that the detected IP on the public page matches the real player IP.

Do not enable `TRUST_PROXY` while players can connect directly to the Node.js port. An incorrect proxy setup can let a client spoof the address sent to Windows Firewall.

## Keep Gatekeeper running

Use Windows Task Scheduler or a service manager to run `scripts\start-gatekeeper.ps1` at startup with elevated privileges.

For Task Scheduler:

1. Create a new task that runs whether the administrator is logged in or not.
2. Enable **Run with highest privileges**.
3. Set the trigger to **At startup**.
4. Set the program to `powershell.exe`.
5. Set the arguments to `-ExecutionPolicy Bypass -File "C:\path\to\IronHaven-Gameserver-Whitelister\scripts\start-gatekeeper.ps1"`.
6. Enable restart on failure in the task settings.

Continuous operation ensures expired rules are removed on time. Startup cleanup also removes expired records after downtime.

## Update

Stop Gatekeeper then run:

```powershell
git pull --ff-only
npm.cmd install
npm.cmd test
```

Restart the application after the checks pass.

## Backup and restore

Stop Gatekeeper before copying runtime data. Back up the entire `data` directory. It contains:

- `whitelister.db`
- SQLite journal files when present
- Uploaded logo files
- `initial-admin.txt` if it has not been deleted

Restore by placing the saved `data` directory back in the project before starting Gatekeeper.

## Test

Run the integration test suite:

```powershell
npm.cmd test
```

The suite uses an isolated temporary database, sample firewall logs and dry-run firewall mode. It tests CAPTCHA verification, whitelist creation, blacklist enforcement, whitelister toggling, log search, admin login, settings updates and clear-all revocation.

## Troubleshooting

### Firewall update failed

- Confirm `FIREWALL_MODE=live`.
- Confirm PowerShell was opened as Administrator.
- Confirm the Windows Defender Firewall service is running.
- Check the audit trail in the admin console.

### Firewall log analyzer is unavailable

- Run `scripts\enable-firewall-logging.ps1` from Administrator PowerShell.
- Restart Gatekeeper after enabling the audit settings.
- Confirm the Gatekeeper process can read the Windows Security event log.
- Set `FIREWALL_LOG_SOURCE=file` to use only `pfirewall.log`.

### The detected IP is the proxy address

- Confirm clients cannot connect directly to the Node.js port.
- Configure one trusted reverse proxy.
- Set `TRUST_PROXY=true` then restart Gatekeeper.

### The player IP changes frequently

The player must return to the public gateway and submit a new whitelist request after the old address expires or is revoked.

### The admin password from `.env` does not work

Values from `.env` create the first account only. Use the existing password or the generated `data/initial-admin.txt` credentials then change the password in the admin console.

## Project structure

```text
public/                 Plain HTML, CSS and browser JavaScript
scripts/firewall.ps1    Validated Windows Firewall operations
scripts/enable-firewall-logging.ps1
scripts/read-firewall-events.ps1
scripts/start-gatekeeper.ps1
server.js               HTTP API, security controls and SQLite logic
tests/server.test.js    Integration test suite
.env.example            Configuration template
```

Runtime data is created under `data` and excluded from Git.

## License

Licensed under the [MIT License](LICENSE).
