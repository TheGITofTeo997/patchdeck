# PatchDeck 2.13.9 - Docker on AMD64 and ARM64

Use the same `docker-compose.yml` on AMD64 servers and 64-bit ARM64 Raspberry Pi.
Docker builds the native image for the host, without a fixed `platform` setting.
Each user builds one architecture; no multi-platform registry image is published.
The ZIP contains the build context, not a prebuilt image. Go runs inside the
Docker build stage and does not need to be installed on the host.

## Requirements

- An AMD64 or ARM64 Linux host. On Raspberry Pi OS / Debian, `uname -m` should
  return `aarch64` and `dpkg --print-architecture` should return `arm64`.
  32-bit ARM (`armhf`) is not supported by this deployment.
- Docker Engine 25 or later (for the health check start interval), an up-to-date
  Docker Compose v2 plugin, and Buildx. Check with `docker version`,
  `docker compose version`, and `docker buildx version`.
- Internet access for base images and Go modules, and OpenSSL for key generation.

## Installation

Clone `https://github.com/TheGITofTeo997/patchdeck.git` and enter its directory,
or extract the Docker ZIP and enter `patchdeck-docker`.
Use the same commands on AMD64 and ARM64:

```bash
# New installations only: refuse to overwrite an existing .env file.
(
  set -eu
  umask 077
  set -C
  master_key=$(openssl rand -hex 32)
  printf 'PATCHDECK_MASTER_KEY=%s\nPUID=%s\nPGID=%s\nTZ=Europe/Rome\n' \
    "$master_key" "$(id -u)" "$(id -g)" > .env
)

docker compose config --quiet
docker compose up -d --build
docker compose ps
docker compose logs --tail=100
```

The image name is `theaccountofteo997/patchdeck:latest`. With `pull_policy: build`,
Compose builds it locally rather than requiring it to exist in a registry.
Docker selects the host architecture unless an external override such as
`DOCKER_DEFAULT_PLATFORM` is set. Change `TZ` in `.env` to your preferred time zone.

Open `https://YOUR_SERVER_IP:6070`, accept the self-signed certificate, and create
the first administrator account. When using a reverse proxy that terminates TLS,
set `PATCHDECK_TLS=false` in `.env`, point the proxy at HTTP port 6070, and access
the dashboard through the proxy's HTTPS URL.

## Data and updates

`data/` holds the database and certificates. The master key in `.env` encrypts
SSH credentials. Protect both in your backups and never upload them to GitHub.
For migration, copy `data/` while the service is stopped and keep the original
master key. The entrypoint assigns data ownership to the configured PUID/PGID.

After backing up, update the source files while preserving `.env` and `data/`:

```bash
docker compose build --pull
docker compose up -d --no-build --pull never
```

## Manual verification

```bash
docker image inspect theaccountofteo997/patchdeck:latest --format '{{.Os}}/{{.Architecture}}'
docker compose exec -T patchdeck /app/patchdeck healthcheck
docker inspect patchdeck --format '{{.State.Health.Status}}'
sh deploy/smoke-docker.sh theaccountofteo997/patchdeck:latest
```

Expect `linux/amd64` or `linux/arm64` for the host, a successful health check, and
`healthy` status. The smoke test uses a temporary volume without contacting
homelab hosts. It checks HTTPS, HTTP, SQLite, custom UID/GID, restart, and volume
persistence, then cleans up its own resources.

## Local builds only

There are no GitHub or Forgejo image build/publish workflows. Pushes, pull requests,
and tags do not start image builds. Users build and verify locally.
The Dockerfile uses BUILDPLATFORM, TARGETOS, and TARGETARCH to compile Go with CGO
disabled, and sets executable permissions on the entrypoint for ZIP deployments.

## Build toolchain and security updates

The builder image is pinned to `golang:1.27.5-alpine`; `api/go.mod` also requires
Go 1.27.5. This includes the standard-library fix for
[CVE-2026-97050](https://pkg.go.dev/vuln/GO-2026-7038).
To rebuild after updating the source and Dockerfile:

```bash
docker compose build --pull --no-cache
docker compose up -d --no-build --pull never
```

Re-scan the newly built image, rather than a previous image with the same tag.

## Homepage widget

Use the built-in opt-in, read-only aggregate endpoint with Homepage's `customapi`
service widget. The default card shows registered hosts, hosts needing patches,
hosts needing reboot, and hosts needing review. Polling reads saved data only;
it never connects to managed hosts or starts scans or jobs.

See the [setup guide](docs/integrations/homepage.md) and the copyable
[services.yaml example](deploy/homepage/services.yaml). A dedicated high-entropy
`PATCHDECK_HOMEPAGE_TOKEN` enables this route only; it is disabled by default.
Keep it private and use Homepage's environment or file-secret substitution.

## Add host SSH user guide

PatchDeck 2.13.8 added **Set up a PatchDeck SSH user** directly to the **Add host**
screen. Expand the guide while filling out the existing form. It offers static
copyable commands, specifies where to run each command, and explains per-host
SSH keys and password-required sudo. It does not execute commands or collect secrets.

## Verification status (2026-12-11)

- Homepage access, aggregate metrics, actual HTTP process, Add host tutorial/form,
  credential non-disclosure, Telegram, and TOTP QR
  regression tests pass with Go 1.27.5 on Windows/AMD64.
- Linux/AMD64 and Linux/ARM64 server binaries compile with CGO disabled; their
  embedded build versions were checked and report Go 1.27.5.
- Official `govulncheck` reports no vulnerabilities in the Linux/ARM64 binary.
- The complete Go suite has one existing failure in
  `TestVerifyHostKeyTOFUFirstTrustAndMismatchBlock` on this Windows environment:
  audit events with equal timestamps are returned in an order the test does not
  expect. The same failure was reproduced on the original upstream source;
  the rest of the suite passes when that test is excluded.
- The Docker ZIP was rebuilt from the current source and its CRC verified.
- Docker is unavailable in the preparation environment. Container startup and
  a container-image scanner have not been run; verify the rebuilt image on your host.
