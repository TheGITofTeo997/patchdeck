#!/usr/bin/env python3
"""Build a versioned installer artifact from reviewed Linux worker binaries."""

import argparse
import base64
import hashlib
from pathlib import Path
import re
import sys

HEADER = r'''#!/bin/sh
# @HELPER_DIGESTS@
set -eu
umask 077

# Authenticate this entire file using the detached signature before execution.
version='@VERSION@'
case "${1:-}" in
    version) printf '%s\n' "$version"; exit 0 ;;
    preflight|verify-ssh-policy|install-restricted|uninstall-restricted|install-standard|uninstall-standard) ;;
    *) printf '%s\n' 'Usage: installer.sh version | preflight | verify-ssh-policy SOURCE_IP | install-restricted --dry-run|--confirm SOURCE_IP | uninstall-restricted --dry-run|--confirm [--restore-sudo] | install-standard --dry-run|--confirm | uninstall-standard --dry-run|--confirm' >&2; exit 2 ;;
esac
if [ "$(/usr/bin/id -u)" != 0 ]; then
    printf '%s\n' 'Run from a local administrator session.' >&2
    exit 1
fi
case "$(/usr/bin/uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) printf '%s\n' 'Unsupported Linux architecture.' >&2; exit 1 ;;
esac
stage=$(/usr/bin/mktemp -d /var/tmp/patchdeck-installer.XXXXXXXX)
cleanup() {
    /usr/bin/rm -f -- "$stage/worker"
    /usr/bin/rmdir -- "$stage"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
case "$arch" in
'''

FOOTER = r'''esac
/usr/bin/chmod 700 "$stage/worker"
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C LC_ALL=C HOME=/ "$stage/worker" "$@"
'''


def build(path: Path, version: str, binaries: dict[str, Path]) -> None:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("version must be a numeric SemVer core")
    machines = {"amd64": 62, "arm64": 183}
    payloads = {}
    helper_digests = []
    for arch, binary in binaries.items():
        data = binary.read_bytes()
        if (len(data) < 64 or data[:6] != b"\x7fELF\x02\x01"
                or int.from_bytes(data[18:20], "little") != machines[arch]):
            raise ValueError(f"{arch} input is not the expected Linux ELF64 binary")
        payloads[arch] = base64.encodebytes(data).decode("ascii")
        helper_digests.append(f"# patchdeck-helper-{arch}-sha256: {hashlib.sha256(data).hexdigest()}")
    with path.open("x", encoding="ascii", newline="\n") as artifact:
        header = HEADER.replace("@VERSION@", version)
        artifact.write(header.replace("# @HELPER_DIGESTS@", "\n".join(helper_digests)))
        for arch, payload in payloads.items():
            end = f"PATCHDECK_PAYLOAD_{arch.upper()}"
            artifact.write(f"    {arch}) /usr/bin/base64 -d > \"$stage/worker\" <<'{end}'\n")
            artifact.write(payload)
            artifact.write(f"{end}\n        ;;\n")
        artifact.write(FOOTER)
    if sys.platform != "win32":
        path.chmod(0o755)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--amd64", type=Path, required=True)
    parser.add_argument("--arm64", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.output, args.version, {"amd64": args.amd64, "arm64": args.arm64})


if __name__ == "__main__":
    main()
