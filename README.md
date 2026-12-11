<p align="center">
  <img src="api/cmd/server/spikeassets/logo.png" alt="PatchDeck" width="96" height="96" />
</p>

<h1 align="center">PatchDeck</h1>

<p align="center">
  A self-hosted dashboard for patching your homelab over SSH.<br />
  Debian · Ubuntu · Proxmox · Docker AMD64 and ARM64
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#updating">Updating</a> ·
  <a href="README-DOCKER.md">Docker guide</a>
</p>

![PatchDeck dashboard](docs/screenshots/dashboard-dark-desktop.png)

PatchDeck scans for available updates, applies patches, manages reboots, and
schedules operations across Linux hosts reachable over SSH. No dedicated agent
needs to be installed on managed hosts.

This repository, [TheGITofTeo997/patchdeck](https://github.com/TheGITofTeo997/patchdeck),
is based on [roydufek's original project](https://github.com/roydufek/patchdeck).
This fork adapts Docker deployment for local builds on **AMD64 and ARM64**,
including Raspberry Pi running a 64-bit operating system.

## Features

- Scan for updates and apply them using `apt-get dist-upgrade`.
- Run operations on individual hosts or groups with live output.
- Detect pending reboots and services that need restarting.
- Schedule scans and updates.
- Organize hosts with tags and filters; review activity and receive notifications.
- Authenticate over SSH with PatchDeck's own key, an imported key, or a password.
- Approve SSH host keys before establishing trusted connections.
- Sign in locally with optional TOTP, or use OIDC SSO and API tokens.
- Store SSH credentials encrypted with AES-256-GCM.

Add each VM or LXC container as a separate host: patching a Proxmox node does not
automatically update its guests.

## Docker: one Compose file for AMD64 and ARM64

The repository includes a single [`docker-compose.yml`](docker-compose.yml).
Docker builds an image for the architecture of the machine running the build.
You do not need a different Compose file for Raspberry Pi.

GitHub source: [TheGITofTeo997/patchdeck](https://github.com/TheGITofTeo997/patchdeck).
Docker Hub image: `theaccountofteo997/patchdeck:latest`.

The image name used by Compose is:

```text
theaccountofteo997/patchdeck:latest
```

Compose uses `build` and `pull_policy: build`, so users build the image from the
local source tree. The image name does not require an existing Docker Hub image.
This repository has no GitHub Actions or Forgejo workflows that automatically
build or publish images.

### Build toolchain

The Docker builder is pinned to Go **1.27.5** (`golang:1.27.5-alpine`), and
`api/go.mod` requires at least that version. This includes the fix for
[CVE-2026-97050](https://pkg.go.dev/vuln/GO-2026-7038) in the Go standard library.
Rebuild the application image to update the embedded standard library; restarting
an existing container does not update its compiled binary.

## Requirements

- An **AMD64** or **ARM64** Linux host.
- Docker Engine **25 or later**, an up-to-date Docker Compose v2 plugin, and Buildx.
- Git to clone the repository and OpenSSL to generate the initial secret.
- Internet access during the build to download base images and Go dependencies.
- SSH access to managed hosts, with sufficient privileges to install updates.

Raspberry Pi requires a 64-bit kernel and userspace. Check them with:

```bash
uname -m
dpkg --print-architecture
```

On Raspberry Pi OS / Debian, expect `aarch64` and `arm64`, respectively.
This deployment does not support 32-bit ARM systems (`armhf`).
Go and Node.js do not need to be installed on the host: compilation runs in Docker.

## Installation

### 1. Get the source

```bash
git clone https://github.com/TheGITofTeo997/patchdeck.git
cd patchdeck
```

Alternatively, download [`releases/patchdeck-2.13.9-docker.zip`](releases/patchdeck-2.13.9-docker.zip),
extract it, and enter the `patchdeck-docker` directory. The ZIP contains the full
Docker build context, not a prebuilt image. The remaining steps are identical.
Only the latest Docker source ZIP is kept in `releases/`; older ZIPs remain
available in Git history.

### 2. Create your configuration

For a **new installation**, generate a random master key and save your user and
group IDs. This command refuses to overwrite an existing `.env` file:

```bash
(
  set -eu
  umask 077
  set -C
  master_key=$(openssl rand -hex 32)
  printf 'PATCHDECK_MASTER_KEY=%s\nPUID=%s\nPGID=%s\nTZ=Europe/Rome\n' \
    "$master_key" "$(id -u)" "$(id -g)" > .env
)
```

Keep `PATCHDECK_MASTER_KEY` safe: it is required to decrypt stored credentials.
When migrating an existing database, reuse its original master key.
Change `TZ` to your preferred IANA time zone if needed.

### 3. Build and start

```bash
docker compose config --quiet
docker compose up -d --build
docker compose ps
docker compose logs --tail=100
```

The first build may take several minutes, especially on Raspberry Pi.

### 4. Open the dashboard

Visit **`https://YOUR_SERVER_IP:6070`** and create the first administrator account.
The initial certificate is self-signed, so your browser will display a warning.

Add hosts from the dashboard. To use PatchDeck's generated key, copy its public
key from **Settings → SSH key** into the remote user's `authorized_keys` file,
then verify and approve the host fingerprint.

## Set up a PatchDeck SSH user

On **Add host**, expand **Set up a PatchDeck SSH user** before completing the form.
The built-in guide provides static, copyable instructions for Debian, Ubuntu, and
Proxmox: create or check the account, generate a separate Ed25519 key per host,
append the public key, require key-only SSH, and verify password-authenticated sudo.
It also explains the account-specific exception for hosts already using
`Defaults rootpw` and when to apply an optional source-IP restriction.

Commands are run manually in the locations indicated. The guide does not execute
commands, collect credentials, or read values from the form. Enter the private key,
optional passphrase, and the dedicated account's sudo password only in the existing
host fields. The standard sudo group grants full root privileges; the guide does
not configure passwordless sudo or require saving the root password.

## Homepage widget

Use the built-in opt-in, read-only aggregate endpoint with Homepage's `customapi`
service widget. The default card shows registered hosts, hosts needing patches,
hosts needing reboot, and hosts needing review. Polling reads saved data only;
it never connects to managed hosts or starts scans or jobs.

See the [setup guide](docs/integrations/homepage.md) and the copyable
[services.yaml example](deploy/homepage/services.yaml). A dedicated high-entropy
`PATCHDECK_HOMEPAGE_TOKEN` enables this route only; it is disabled by default.
Keep it private and use Homepage's environment or file-secret substitution.

## Configuration

These variables can be set in `.env`; the included Compose file already passes
them to the container:

| Variable | Compose default | Purpose |
| --- | --- | --- |
| `PATCHDECK_MASTER_KEY` | Required | A random secret of at least 32 characters used to encrypt credentials. |
| `PUID` | `1000` | User ID used to run PatchDeck. |
| `PGID` | `1000` | Group ID used to run PatchDeck. |
| `TZ` | `Europe/Rome` | Time zone for scheduled operations. |
| `PATCHDECK_TLS` | `true` | Built-in HTTPS; set to `false` behind a reverse proxy that terminates TLS. |

The published port is `6070`. To change the host port, edit the left-hand side
of `6070:6070` in `docker-compose.yml`.

For advanced configuration, add variables to the Compose `environment` section.
Available options include:

| Variable | Application default | Purpose |
| --- | --- | --- |
| `PATCHDECK_SSH_TIMEOUT_SECONDS` | `20` | SSH connection timeout. |
| `PATCHDECK_EXEC_TIMEOUT_SECONDS` | `600` | Maximum duration of remote commands. |
| `PATCHDECK_CONNECTIVITY_TIMEOUT_SECONDS` | `15` | Host connectivity check timeout. |
| `PATCHDECK_BULK_CONCURRENCY` | `4` | Maximum number of hosts processed concurrently. |
| `PATCHDECK_APPLY_STAGGER_SECONDS` | `0` | Minimum delay between starting updates on different hosts. |
| `PATCHDECK_APPRISE_URL` | Unset | Default notification destination. |

Adding a variable only to `.env` does not automatically pass it to the container:
it must also be referenced in Compose.

### Reverse proxy

When Traefik, Caddy, or Nginx Proxy Manager handles HTTPS, add this to `.env`:

```dotenv
PATCHDECK_TLS=false
```

Point the proxy to `http://YOUR_SERVER_IP:6070` and access the dashboard through
the proxy's HTTPS URL. Session cookies require HTTPS in the browser.
Apply configuration changes with `docker compose up -d`.

## Telegram notifications

In **Settings → Notifications**, use an Apprise-style destination URL:

```text
tgram://BOT_TOKEN/CHAT_ID
```

`telegram://` is also supported. Use the bot token from BotFather and the target
chat ID, not the bot username. For private chats, open the bot and send `/start`
first. For groups and channels, add the bot and grant posting permissions where
required. Keep any minus sign in a group or supergroup ID.

For a forum topic, add its message thread ID:

```text
tgram://BOT_TOKEN/-1001234567890?message_thread_id=42
```

The test button reports known Telegram errors with actionable hints without
echoing tokens or raw API responses. HTTP 400 alone does not identify the cause:
check the chat ID, bot access, and topic ID based on the displayed hint.

## Two-factor authentication

Open **Settings → Two-factor authentication**, select **Set up 2FA**, and scan
the QR code with an authenticator app. You can also enter the displayed secret
manually. Enter the current six-digit code to confirm and save the recovery codes.
The QR is generated locally and embedded in the page; no external QR service is used.

## Verification and management

```bash
# Service status and health check
docker compose ps
docker compose exec -T patchdeck /app/patchdeck healthcheck

# Actual image architecture
docker image inspect theaccountofteo997/patchdeck:latest --format '{{.Os}}/{{.Architecture}}'

# Follow logs and stop the deployment
docker compose logs -f --tail=100
docker compose down
```

To test HTTPS, HTTP, SQLite, custom UID/GID, restart, and volume persistence:

```bash
sh deploy/smoke-docker.sh theaccountofteo997/patchdeck:latest
```

This test uses temporary resources and does not contact your homelab hosts.
Builds and startup on each architecture must be verified in the user's
environment; static checks do not replace runtime tests.

## Updating

Back up `.env` and `data/` before updating the source and rebuilding:

```bash
git pull --ff-only
docker compose build --pull
docker compose up -d --no-build --pull never
docker compose ps
```

If you use the ZIP, extract the updated files while keeping your existing `.env`
and `data/`, then run the same Docker commands. Do not regenerate the master key.

## Backups and credentials

The `./data:/data` mount stores the database, certificates, and application state.
For a consistent backup, stop the service, copy `.env` and the entire `data/`
directory to a protected location, then start the service again:

```bash
docker compose stop
# Copy .env and data/ to your protected backup destination.
docker compose start
```

Do not upload `.env`, private keys, or `data/` to GitHub. Use credentials dedicated
to PatchDeck and enable 2FA; keep the dashboard on a trusted network or VPN.
Database encryption does not protect keys from an attacker who compromises the
server running the application: PatchDeck must be able to decrypt them to connect.

## Credits and license

Original application: [roydufek/patchdeck](https://github.com/roydufek/patchdeck).
This fork adapts Docker deployment and documentation for
`TheGITofTeo997/patchdeck`, with one Compose file and local AMD64/ARM64 builds.

Distributed under the [MIT license](LICENSE). The original author's copyright
notices are preserved in the license file.
