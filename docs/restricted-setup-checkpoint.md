# Restricted setup development checkpoint

The release candidate is v2.14.0. The GitHub release is gated on verifying the
exact installer and documenting how users establish trust in the release signing key.

## Application and host installer

- Add Host defaults to Standard. A verified installer enables the Restricted
  option and installer downloads. Restricted hosts register in **Pending
  Setup** with a pinned host key and key-only credentials. A conversion can
  stage another SSH account or credential while the original credentials
  remain encrypted. Verification activates the candidate and replaces the old
  credentials in the same transaction.
- The signed installer has Standard and Restricted entry points. Pages serve the
  artifact, signature and public-only host declaration. The local administrator
  runs the installer after a dry run. The verified Restricted receipt ties the
  installed helper to the signed installer payload. An SSH version reply on its
  own does not complete setup.
- Restricted analysis and Apply use two fixed systemd units with exclusive
  privileges, one running operation, persistent IDs and bounded output. The
  dashboard, APIs and scheduler use the Restricted transport after verification.
  A dashboard Apply task is bound atomically to the worker run. If it is
  resumed after completion, PatchDeck asks only for the existing result.
- The installer reviews the existing APT trust paths, local account and group,
  authorized keys, effective sudo privileges and SSH rules. It refuses
  ambiguous rules and validates the applicable policy before reloading SSH.
  Uninstall checks for drift and preserves extra data and pre-existing accounts.
  Restricted removal asks explicitly before restoring prior broad sudo.

## Evidence

- The full Go application suite runs on the Windows preparation host. Its
  existing SSH audit regression now has deterministic ordering when timestamps
  are equal. Linux AMD64 and ARM64 helper binaries cross-compile.
- Debian 13 AMD64 provided real OpenSSH, systemd 257, sudo and APT. Verified
  Restricted installation, repeated no-op, allowed key status, arbitrary-command,
  PTY and forwarding denial, and a real scan of 250 upgradable and 20 held
  packages. Verified a new account and conversion of an existing Bash and sudo
  account, including explicit restoration of its original privileges and key.
  The APT trust check correctly refused two group-writable Docker repository
  files. Their modes were temporarily tightened for the test and restored.
  Temporary PatchDeck accounts and files were removed after the tests.
- Ubuntu 24.04 was tested in a disposable, offline container with PID 1
  systemd, private cgroups and no host mounts. It used the real SSH listener,
  sudo policy and worker units. The fixture refused an overlapping SSH policy and
  verified that Restricted left an existing global `rootpw` default intact.
  Plain shell and SFTP were rejected, and the second install created no jobs,
  did not change the manifest and did not add an SSH reload event.
  The local package fixture confirmed a real Apply, preserved held packages,
  refused a new dependency, and returned the same run after a client disconnect.
  Overlapping scan and uninstall during Apply failed safely. Standard kept
  ordinary SSH, required the account password for sudo and preserved added
  home data during the removal review. An existing Standard account retained its
  original authorized key file, permissions, account and group after uninstall.
- The real PatchDeck HTTP server in the Ubuntu fixture accepted the signed
  installer, rendered both forms, blocked force requests while pending, verified
  the pinned host, scanned through the API, applied through the dashboard, and
  converted a Standard registration while preserving settings. The Docker
  archive is generated as a build context with verified membership and CRC.
  The archive built an AMD64 Docker image and passed its container health check.
- OpenSSH verifies the current candidate tested with the dedicated Ed25519
  release signing key and rejects changed bytes. The private key remains in the
  maintainer’s custody. The public key and fingerprint are published on GitHub only. The first
  retrieval has no independent verification channel unless the user has pinned the key separately.

- Both Linux helper binaries built identically from the checkout and from the
  Docker source archive with `-mod=readonly -trimpath -buildvcs=false`. The
  resulting signed installer has SHA-256
  `77f23031c914e0d43a076cff4b4f7d26175f96df946cfcf7b55711d3d23cc2ea`.
  The Ubuntu host lifecycle and the real PatchDeck HTTP fixture passed with
  this exact reproducible installer and the release signing key.

## Remaining qualification

- ARM64 has binary build coverage; a physical Raspberry Pi runtime test has
  not been performed. Ubuntu tests
  exercised a systemd container rather than a standalone VM.
- Publish the public signing key and fingerprint on the GitHub release and
  explain first-use trust. Keep Git history and previous releases intact.
