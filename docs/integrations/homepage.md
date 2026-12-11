# Homepage service widget

PatchDeck 2.13.9 supports [Homepage](https://gethomepage.dev) through its existing
[customapi service widget](https://gethomepage.dev/widgets/services/customapi/).
No Homepage fork, plugin, or patch is required. This guide contains placeholders
only and does not change your Homepage installation.

## What the widget shows

| Field | Default label | Meaning |
| --- | --- | --- |
| `hosts_total` | Hosts | All currently registered hosts, including hosts with checks disabled. |
| `hosts_needing_patches` | To patch | Hosts whose latest saved scan contains at least one actionable package update. Deferred/phased updates are excluded. |
| `hosts_needing_reboot` | Reboot | Hosts whose saved scan flags a pending reboot or contains saved services classified as requiring reboot. |
| `hosts_needing_review` | Review | Hosts with no saved scan, invalid saved scan fields, failed package-list refresh, future-dated or at least 24-hour-old snapshots, or a retained scan failure at or after their latest snapshot. |

Counts overlap: a host can need patches, a reboot, and review. A failed scan does
not erase the previous positive findings. Counts describe stored observations,
not live reachability or proof that a host is healthy. The endpoint never invents
an up-to-date or healthy state for unknown hosts.

Only retained `scan_ok` / `scan_fail` activity records can identify a failed scan;
log pruning and legacy paths that did not persist failures cannot be reconstructed.
The 24-hour review cutoff helps flag old observations but does not replace scanning.
Schedule scans separately in PatchDeck at a frequency appropriate for your hosts.

Optional metadata fields are `oldest_snapshot_at`, `latest_snapshot_at`, and
`generated_at` (UTC timestamps). Snapshot timestamps are `null` when no structurally
valid saved snapshot exists. They describe the saved data, not a scan triggered by
the widget; `generated_at` is only the response time. A newer failed scan can
coexist with older valid snapshot timestamps.

## 1. Enable the aggregate endpoint in PatchDeck

By default **GET `/api/homepage` is disabled** and returns HTTP 404. Set a dedicated
`PATCHDECK_HOMEPAGE_TOKEN` to enable it. It must be `pdh_` followed by 64 random hex
characters (32 random bytes / 256 bits). Do not reuse the master key, an admin
password, an API token, or any SSH credential.

For example, generate a token into a private file on your own machine:

```bash
(
  set -eu
  umask 077
  set -C
  token=$(openssl rand -hex 32)
  printf 'pdh_%s' "$token" > patchdeck_homepage_token
)
```

The command refuses to overwrite an existing token file. Add or update this entry
in PatchDeck's private `.env`, replacing the placeholder with the generated file's
complete contents:

```dotenv
PATCHDECK_HOMEPAGE_TOKEN=pdh_REPLACE_WITH_64_RANDOM_HEX_CHARACTERS
```

The supplied Compose passes this variable to PatchDeck; recreate the service after
changing it. Configuration is read at startup. Leave it empty to disable the route.
Never commit `.env` or the token file. The repository excludes both from Git and
Docker build context. The token grants access only to these aggregate counts and
timestamps: no inventory, host names, IPs, package lists, secrets, or actions.

## 2. Supply the token to Homepage

Use Homepage's documented
[environment-secret substitution](https://gethomepage.dev/installation/docker/#using-environment-secrets).
Merge this environment entry into your existing Homepage Compose service:

```yaml
services:
  homepage:
    environment:
      HOMEPAGE_VAR_PATCHDECK_TOKEN: ${PATCHDECK_HOMEPAGE_TOKEN:?Set the dedicated PatchDeck widget token}
```

Supply the same token through that deployment's private environment or `.env`.
Keep its existing image, networks, authentication, and other settings unchanged.

Alternatively, mount a readable secret file and use `HOMEPAGE_FILE_` substitution:

```yaml
services:
  homepage:
    environment:
      HOMEPAGE_FILE_PATCHDECK_TOKEN: /run/secrets/patchdeck_homepage_token
    secrets:
      - patchdeck_homepage_token
secrets:
  patchdeck_homepage_token:
    file: ./patchdeck_homepage_token
```

For this alternative, change the header placeholder in the example below to
`"{{HOMEPAGE_FILE_PATCHDECK_TOKEN}}"`. The secret file contains only the token,
not an environment assignment. Recreate/reload Homepage as required by your
installation after changing its configuration or secret.

## 3. Add the service widget

Copy [deploy/homepage/services.yaml](../../deploy/homepage/services.yaml) into
your Homepage `services.yaml`, merging its group with your existing configuration.
Replace the example internal URL with the URL reachable **from Homepage**.

```yaml
- Homelab:
    - PatchDeck:
        href: https://patchdeck.internal.example
        description: Saved fleet patch status
        widget:
          type: customapi
          url: https://patchdeck.internal.example/api/homepage
          method: GET
          refreshInterval: 60000
          headers:
            X-Patchdeck-Token: "{{HOMEPAGE_VAR_PATCHDECK_TOKEN}}"
          mappings:
            - field: hosts_total
              label: Hosts
              format: number
            - field: hosts_needing_patches
              label: To patch
              format: number
            - field: hosts_needing_reboot
              label: Reboot
              format: number
            - field: hosts_needing_review
              label: Review
              format: number
```

`refreshInterval` is in milliseconds. Use **60 seconds or longer**. Polling reads
the SQLite snapshots and the latest indexed, retained scan event per registered
host. It performs no SSH connections, scans, jobs, notifications, or state writes.

## Network, caching, and token rotation

- Keep both services and the endpoint on a private network or VPN. Do not expose
  the endpoint publicly just because it has a token. If your reverse proxy is
  Internet-facing, restrict this exact route to the internal network.
- Prefer HTTPS with a certificate trusted by Homepage (such as your internal CA
  installed in its trust store). The built-in self-signed certificate is not
  automatically trusted. Do not disable TLS verification globally to work around it.
  Plain HTTP is appropriate only on an isolated, trusted service network with TLS
  terminated at a trusted proxy when needed.
- Send the token only in `X-Patchdeck-Token`, never in a URL, query string, or
  screenshot. Session cookies and general API credentials cannot replace it.
- Responses and errors use `Cache-Control: private, no-store, max-age=0` and
  `Vary: X-Patchdeck-Token`. Configure proxies not to log this header or cache the
  response. Homepage retains its normal refresh interval.
- Rotate by generating a new independent token, updating both deployments'
  private configuration, and recreating the services. The old token stops working
  when PatchDeck restarts. A temporarily mismatched token must produce an error,
  not healthy zero counts. Removing the PatchDeck token disables the route.

## Error behavior and verification

- `404`: the feature is not configured.
- `401`: the dedicated header is missing or incorrect.
- `405`: the authenticated request used a method other than GET.
- `503`: the database summary is unavailable; no zero-valued summary is returned.

The dedicated token cannot authorize normal API routes or scan/apply actions.
Verify the widget on your own Homepage installation after configuring it. This
release tests the HTTP entry point and configuration using isolated fixtures,
including an SQLite connection forced into read-only mode; it does not deploy
Homepage or modify any managed hosts.
