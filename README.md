<p align="center"><img src="docs/patchdeck-plus-logo.svg" width="88" height="88" alt="PatchDeck Plus logo"></p>
<h1 align="center">PatchDeck Plus</h1>
<p align="center">A self-hosted dashboard for keeping your Debian-based fleet patched over SSH.</p>

![PatchDeck fleet dashboard, dark mode](docs/screenshots/fleet-dashboard-v2.15-dark.png)

**PatchDeck Plus** is this GitHub fork. The app is still **PatchDeck**. Run it in Docker on Linux **AMD64 or ARM64**, including Raspberry Pi with a 64-bit OS. It manages Debian, Ubuntu and Proxmox hosts over SSH without a background agent on those machines. Add VMs and LXC guests separately to manage their updates.

## Features

| Area | What PatchDeck does |
| --- | --- |
| Fleet | Sidebar, fleet health and security summary, host groups, tags, search and filters; light and dark themes with responsive desktop and mobile layouts. |
| Host cards | Upload a PNG/JPEG under **Edit host → Name** for an optional custom icon. The image is stored locally as a thumbnail. The eye reveals an address masked by default where it is displayed on a card; IP search still works. Masking is visual, not access control. |
| Patching | Scan APT updates, review package and security counts, apply updates to individual or selected hosts, and follow live output. |
| Restarts | Detect pending reboots and stale services. Standard hosts support reboots and supported service restarts. Exclude individual hosts from bulk reboots. |
| Scheduling | Schedule scans and applies, review runs and activity, and opt a host out of scheduled applies without disabling scans. |
| SSH | Verify host fingerprints, use app-generated or imported SSH keys, rotate the application key, or use passwords on Standard hosts. Credentials are encrypted at rest with AES-256-GCM. |
| Access | Local accounts with optional TOTP and recovery codes, [OIDC SSO](docs/oidc.md), and API tokens for automation. |
| Integrations | Telegram per-host notifications and fleet digests; an opt-in, read-only Homepage widget. |

## Screenshots

| Light dashboard | Bulk selection |
| --- | --- |
| ![Light theme](docs/screenshots/dashboard-light-desktop.png) | ![Bulk selection](docs/screenshots/dashboard-select-dark-desktop.png) |
| **Host detail** | **Schedules** |
| ![Host detail](docs/screenshots/host-detail-dark-desktop.png) | ![Schedules](docs/screenshots/schedules-dark-desktop.png) |
| **Activity** | **Settings** |
| ![Activity](docs/screenshots/activity-dark-desktop.png) | ![Settings](docs/screenshots/settings-dark-desktop.png) |

<p align="center">
  <img src="docs/screenshots/dashboard-dark-mobile.png" alt="Dashboard on mobile" width="260">
  <img src="docs/screenshots/host-detail-light-mobile.png" alt="Host details on mobile" width="260">
</p>

## Quick start

Requires Docker Engine 25+ and Compose v2 on a 64-bit Linux host, plus SSH access to the hosts you manage. On a Pi, `uname -m` should report `aarch64`; 32-bit ARM is not supported.

1. Copy [docker-compose.yml](docker-compose.yml) into a deployment directory. For the [prebuilt Docker Hub image](https://hub.docker.com/r/theaccountofteo997/patchdeck/tags), remove `pull_policy: build` and the entire `build:` block. Use `theaccountofteo997/patchdeck:latest` or pin `theaccountofteo997/patchdeck:2.15.3`.
2. **For a new install only**, create `.env` without overwriting an existing file:

```bash
(
  set -eu
  umask 077
  set -C
  printf 'PATCHDECK_MASTER_KEY=%s\nPUID=%s\nPGID=%s\nTZ=Europe/Rome\n' \
    "$(openssl rand -hex 32)" "$(id -u)" "$(id -g)" > .env
)
```

3. Run:

```bash
docker compose pull patchdeck
docker compose up -d --no-build patchdeck
docker compose ps
```

4. Open **`https://YOUR_SERVER_IP:6070`** and create the first administrator. The built-in certificate is self-signed. For an HTTPS reverse proxy set `PATCHDECK_TLS=false` and proxy to the HTTP port. The browser-facing URL should still use HTTPS, including for secure session cookies. Keep the dashboard on a trusted network or VPN.

The fleet overview counts hosts needing a full reboot separately from hosts that only need service restarts. Confirm a reboot from an eligible Standard host's details. Reboot Restricted hosts manually, then scan again.

For a **local build**, keep the original Compose build settings and run `docker compose up -d --build patchdeck`. Build from a checkout or the [source archive from GitHub Releases](https://github.com/TheGITofTeo997/patchdeckplus/releases/tag/v2.15.3); the ZIP is not a prebuilt image. Go and Node do not need to be installed on the deployment host. See the [Docker guide](README-DOCKER.md) and [ARM64 notes](README-DOCKER-ARM64.md).

## Standard and Restricted hosts

| Mode | Setup and privileges |
| --- | --- |
| **Standard** | No installer. Configure SSH on the target, add the host, verify its fingerprint, and grant the privileges needed for your chosen operations. Standard applies use `apt-get dist-upgrade`. |
| **Restricted** | SSH key only and a signed installer run by a local administrator on the target. No sudo password, interactive shell, forwarding, or general-purpose sudo for the PatchDeck account. Two fixed systemd units allow scan and `apt-get upgrade` of already installed packages. Reboots remain manual. |

Select the mode in **Add host** or start a guided Restricted conversion from a Standard host's detail page. Installer and signature downloads appear in Restricted setup only. Use the [signed installer guide](docs/host-onboarding.md), verify the SSH host key and the installer signature, and finish with **Verify connection**. Pending hosts cannot run maintenance jobs; the lock marks a verified Restricted host. The installer uses the supplied source IP for configuration checks, not as an allowlist.

Canceling a pending conversion preserves the existing host's Standard credentials and history; a new pending entry can be discarded. Canceling in the app does not undo remote changes. If you already ran the installer, follow the guide for the separate host-side rollback.

New app-generated SSH keys use **ECDSA P-384**. Existing supported keys, including Ed25519 and P-256, can be reused. For a new external key: `ssh-keygen -t ecdsa -b 384 -a 100`. The client key and the SSH server's host key are distinct.

## Notifications and integrations

- **Telegram:** In **Settings → Notifications**, use `tgram://BOT_TOKEN/CHAT_ID`; `telegram://` is also supported. For a forum topic append `?message_thread_id=42`. Use the bot token from BotFather and the target chat ID; start the bot in private chats and grant posting access where required. Keep the token secret.
- **Fleet digest:** Shows update/security counts and all available package names per eligible host. Saved results are labeled with scan time, and the digest never kicks off extra scans. Long digests split into numbered messages. Per-host delivery is also available.
- **Homepage:** The read-only widget shows host totals, pending patches, reboots, and hosts needing attention. It reads stored data and does not contact hosts. Enable it with a separate `PATCHDECK_HOMEPAGE_TOKEN`. See the [Homepage guide](docs/integrations/homepage.md) and [YAML example](deploy/homepage/services.yaml).
- **2FA:** Under **Settings → Two-factor authentication**, scan the locally generated QR code, confirm the authenticator code and securely save the recovery codes.

## Configuration

| Variable | Purpose |
| --- | --- |
| `PATCHDECK_MASTER_KEY` | Required secret, at least 32 characters. Keep the same key when moving or upgrading an existing deployment. |
| `PUID`, `PGID` | Runtime user and group IDs; default to 1000 in the provided Compose file. |
| `TZ` | Schedule time zone; the example uses `Europe/Rome`. |
| `PATCHDECK_TLS` | Built-in TLS, enabled by default. |
| `PATCHDECK_HOMEPAGE_TOKEN` | Optional widget credential, disabled when unset. |
| `PATCHDECK_HOST_INSTALLER_PATH`, `PATCHDECK_HOST_INSTALLER_PUBLIC_KEY_PATH` | Optional installer bundle mounted read-only for Restricted onboarding. |

SSH/connectivity and execution timeouts, bulk concurrency, apply staggering and default notification destination can be passed explicitly in the Compose `environment:` section. See [.env.example](.env.example) and [deployment documentation](README-DOCKER.md). A line in `.env` alone does not pass a variable into a container unless Compose references it.

## Upgrade and back up

1. Stop PatchDeck and make a protected copy of `.env` and the entire directory mounted at `/data`.
2. Keep the **same master key and data mount**, and preserve any read-only onboarding bind mount.
3. For Docker Hub, update your pinned tag if applicable, then run:

```bash
docker compose pull patchdeck
docker compose up -d --no-build patchdeck
docker compose exec -T patchdeck /app/patchdeck healthcheck
```

Custom icons are stored in the mounted database. The upgrade adds a nullable column for them. The 2.15 release does not change the signed Restricted installer or host policy. **No re-onboarding is required.** For controlled rollback, pin your prior image; preserve the pre-upgrade backup and restore it only if necessary, with the service stopped.

Do not upload `.env`, real host credentials, private keys or `/data` to GitHub. See [SECURITY.md](SECURITY.md) for reporting and security guidance.

## Credits and license

Based on [roydufek/patchdeck](https://github.com/roydufek/patchdeck). This fork adds the Docker distribution and its own features and UI changes. Released under the [MIT license](LICENSE); upstream copyright notices are preserved.
