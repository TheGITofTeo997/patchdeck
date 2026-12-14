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
  <a href="#host-onboarding-standard-or-restricted">Host onboarding</a> ·
  <a href="#telegram-notifications">Telegram</a> ·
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
This fork supports both ready-to-run Docker images and local builds on **AMD64
and ARM64**, including Raspberry Pi with a 64-bit operating system.

## Features

- Scan and patch managed hosts in Standard or Restricted mode.
- Run operations on individual hosts or groups with live output.
- Detect pending reboots and services that need restarting.
- Schedule scans and updates.
- Organize hosts with tags and filters, review activity, and receive fleet digests.
- Authenticate over SSH with PatchDeck's own key, an imported key, or a password.
- Approve SSH host keys before establishing trusted connections.
- Sign in locally with optional TOTP, or use OIDC SSO and API tokens.
- Store SSH credentials encrypted with AES-256-GCM.

Add each VM or LXC container as a separate host: patching a Proxmox node does not
automatically update its guests.

## Interface

The dashboard opens on the whole fleet: a sidebar for Fleet, Activity, Schedules
and Settings, one summary strip (fleet health, pending and security updates,
reboots and restarts) and a single host list with columns for system, status and
last scan. Hosts that need attention are grouped first. The look is frosted glass
over a soft teal light, in a light and a dark theme, and it works on phones.

| Light theme | Selecting hosts for a bulk action |
|---|---|
| ![Dashboard, light theme](docs/screenshots/dashboard-light-desktop.png) | ![Selecting hosts](docs/screenshots/dashboard-select-dark-desktop.png) |
| **Host detail** | **Schedules** |
| ![Host detail](docs/screenshots/host-detail-dark-desktop.png) | ![Schedules](docs/screenshots/schedules-dark-desktop.png) |
| **Activity** | **Settings** |
| ![Activity](docs/screenshots/activity-dark-desktop.png) | ![Settings](docs/screenshots/settings-dark-desktop.png) |

<p align="center">
  <img src="docs/screenshots/dashboard-dark-mobile.png" alt="Dashboard on a phone" width="260" />
  <img src="docs/screenshots/host-detail-light-mobile.png" alt="Host detail on a phone" width="260" />
</p>

## Docker: AMD64 and ARM64

Pull the prebuilt [Docker Hub image](https://hub.docker.com/r/theaccountofteo997/patchdeck/tags)
for a quick install. Use `theaccountofteo997/patchdeck:latest` for the current
release or pin `theaccountofteo997/patchdeck:2.14.2` for a fixed version. Docker
selects AMD64 or ARM64 automatically.

The checked-in [Compose file](docker-compose.yml) defaults to a source build.
For Docker Hub, keep `image:` and remove `pull_policy: build` and the entire
`build:` block. The rest of the Compose file works for either path.

### Build toolchain

The Docker builder is pinned to Go **1.27.5** (`golang:1.27.5-alpine`), and
`api/go.mod` requires at least that version. This includes the fix for
[CVE-2026-97050](https://pkg.go.dev/vuln/GO-2026-7038) in the Go standard library.
Rebuild the application image to update the embedded standard library; restarting
an existing container does not update its compiled binary.

## Requirements

- An **AMD64** or **ARM64** Linux host.
- Docker Engine **25 or later** and Docker Compose v2. Buildx is needed for local image builds only.
- OpenSSL to generate the initial secret; Git is optional.
- Internet access for the Docker Hub pull or source build.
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

### 1. Choose Docker Hub or a local build

**Docker Hub (recommended):** Download [docker-compose.yml](https://raw.githubusercontent.com/TheGITofTeo997/patchdeck/main/docker-compose.yml)
into your deployment directory. Under `services.patchdeck`, remove `pull_policy: build`
and all of `build:`, including `context:` and `dockerfile:`. Keep the `image:`,
environment and volume settings.

**Local build:** Clone this repository and enter it, or extract the
[Docker source ZIP](releases/patchdeck-2.14.2-docker.zip) and enter `patchdeck-docker`.
The ZIP contains build sources, not a prebuilt image. Only the latest ZIP is
kept in `releases/`; earlier archives remain in Git history.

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

### 3. Start the service

For the Docker Hub image:

```bash
docker compose config --quiet
docker compose pull patchdeck
docker compose up -d --no-build patchdeck
docker compose ps
```

For a local build, run `docker compose up -d --build patchdeck` instead of the
pull and start commands above.

### 4. Open the dashboard

Visit **`https://YOUR_SERVER_IP:6070`** and create the first administrator account.
The initial certificate is self-signed, so your browser will display a warning.

## Host onboarding: Standard or Restricted

| Mode | How it works |
| --- | --- |
| **Standard** (default) | Uses the configured SSH credentials and sudo privileges. Patching uses `apt-get dist-upgrade`. |
| **Restricted** (per host) | Uses an SSH key and a signed host installer. No sudo password is needed. The dedicated account cannot open a shell or use general-purpose sudo. PatchDeck can scan and upgrade already installed packages with `apt-get upgrade` through two fixed systemd units. Reboots remain manual. |

Select the mode when adding a host, or start a Restricted conversion from the
details page of an existing Standard host. Verify the SSH host key, follow the
[signed installer guide](docs/host-onboarding.md), then select **Verify connection**.
A host in **Pending Setup** does not run patch jobs. Verified Restricted hosts
show a lock in the dashboard. The source IP requested by the installer is used
for setup verification, not to create an IP allowlist.

For manual Standard setup with an app-generated key, copy the public key from
**Settings → SSH key** to the remote user's `authorized_keys`, then verify and
approve the host fingerprint.

Use **Cancel Restricted setup** to return an existing pending conversion to
Standard without losing its credentials or history, or to discard a new
pending host. If you already installed the policy on the host, revert it there
first. Cancelling in the dashboard does not change the remote machine.

## SSH keys

For the signed optional host installer and Restricted setup, see
[Host onboarding](docs/host-onboarding.md).

New PatchDeck-generated keys use ECDSA P-384. For a new key generated on
your computer, use `ssh-keygen -t ecdsa -b 384 -a 100`. Existing supported keys
can be reused, including Ed25519 and ECDSA P-256. The remote server's SSH host
key is independent of the key used to log in.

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

### Fleet digest

Choose **Digest** in **Settings → Notifications** for a consolidated
Telegram update. It groups hosts, shows update and security totals, and lists
all available package names. When it includes a host from a saved scan, its
scan time is shown; the digest does not start another scan. Long digests split
into numbered parts. **Per-host** delivery is still available.

Example:

```text
📋 PatchDeck
📦 3 updates on 2 hosts
🛡 1 security

🖥️ dns-pi · 2 updates · 1 security
curl, openssh-server

🖥️ build-vm · 1 update
git
```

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

Back up `.env` and the directory mounted at `/data` before updating. Keep the
same master key and any existing read-only onboarding mount.

**Docker Hub:** If you pinned a version, change the image tag in Compose first.
From the existing deployment directory, run:

```bash
docker compose pull patchdeck
docker compose up -d --no-build patchdeck
docker compose ps
```

**Local build:** Update the source with `git pull --ff-only` or extract the new
source ZIP. Keep your configuration and data, then run:

```bash
docker compose build --pull patchdeck
docker compose up -d --no-build --pull never patchdeck
docker compose ps
```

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
`TheGITofTeo997/patchdeck`, with one Compose file for AMD64/ARM64 pulls and local builds.

Distributed under the [MIT license](LICENSE). The original author's copyright
notices are preserved in the license file.
