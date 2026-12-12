# Restricted installer signing

The versioned installer bundles the Linux AMD64 and ARM64 host helper. The host
declaration is a separate JSON document with its protocol version, profile and
public key. It is never executed as shell code.

Release preparation requires an authorized signing identity. Build the installer
from the tagged source and sign the exact output bytes with an approved OpenSSH
release key under the namespace `patchdeck-installer`. Use the principal
`patchdeck-release` in the OpenSSH allowed-signers file. Publish the detached
signature beside the artifact. The release publishes the public key alongside the signed artifact on GitHub.
Use a separately trusted copy of the key or fingerprint if available. A first
download from GitHub relies on the authenticity of this repository and release;
it does not provide an independent trust channel.

## Public release signing fingerprint

```text
SHA256:V5PwJ82EDZX/TwX6kz0cf84PqM+3JZ5kbGE5WbbVDis
```

Download the installer, its detached signature and the public key from the
official PatchDeck GitHub release. Compare the public key fingerprint before use
and retain the trusted key or fingerprint separately for subsequent releases.
Do not accept an unexpected key change. This first-use check relies on the
same GitHub release unless you already have a trusted copy from elsewhere.

```sh
ssh-keygen -lf patchdeck-release.pub -E sha256
(umask 077; printf 'patchdeck-release '; cat patchdeck-release.pub) > patchdeck-allowed-signers
```

Before any invocation, verify the downloaded installer with that allowed-signers file:

```sh
ssh-keygen -Y verify -f ./patchdeck-allowed-signers \
  -I patchdeck-release -n patchdeck-installer \
  -s patchdeck-installer.sh.sig < patchdeck-installer.sh
```

Proceed only after a successful exit status. Test rejection of a modified
artifact with the same trusted key and signature. Keep the administrator session
open during installation, policy validation and the first SSH connection.
Restricted release publication remains gated on the authorized signature and
qualification checks recorded in the development checkpoint.


## Reproduce the installer

Check out the release tag and use the Go version pinned in the Dockerfile.
From the repository root, build both Linux helpers and assemble the script.
The build flags keep local paths and Git checkout metadata out of the helper
payloads, so the Docker source archive can reproduce the same installer.

```sh
version=2.14.0
out=$(mktemp -d)
for arch in amd64 arm64; do
  (cd api && GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
    go build -mod=readonly -trimpath -buildvcs=false \
      -o "$out/restricted-$arch" ./cmd/restricted-host) || exit 1
done
python3 deploy/restricted/build-installer.py --version "$version" \
  --amd64 "$out/restricted-amd64" --arm64 "$out/restricted-arm64" \
  --output "$out/patchdeck-installer.sh"
```

Use the release version in `version`. The detached signature covers the
resulting script bytes, including both helper digests.

## PatchDeck server configuration

Place the verified installer, its adjacent `.sig` file, and the trusted
OpenSSH public key in a read-only directory available to PatchDeck. Point the
application at the installer and the public key. Configure the Compose service
with the following paths if running in Docker.

```yaml
services:
  patchdeck:
    volumes:
      - ./onboarding:/run/patchdeck-onboarding:ro
    environment:
      PATCHDECK_HOST_INSTALLER_PATH: /run/patchdeck-onboarding/patchdeck-installer.sh
      PATCHDECK_HOST_INSTALLER_PUBLIC_KEY_PATH: /run/patchdeck-onboarding/patchdeck-release.pub
```

PatchDeck validates the detached signature at startup and serves the verified
bytes to authenticated users. Restart PatchDeck to load a different verified
artifact. Keep the signing private key on the maintainer’s machine. Host
administrators can verify signatures independently before they run the script.
See [Host onboarding](host-onboarding.md) for installing or removing either
profile.
