# Host onboarding

PatchDeck defaults to Standard. Existing Standard hosts keep their SSH
credentials and package operation behavior. The optional installer supports
Debian and Ubuntu hosts with APT and systemd. The installer uses a separate
JSON declaration containing the profile and a single SSH public key.

## Verify the installer

Obtain the release public key and check its fingerprint. If you have an independently trusted copy, compare against it. Otherwise the first download relies on the authenticity of the official GitHub release. Put the key in an OpenSSH
allowed-signers file under the `patchdeck-release` principal. Keep the file on
the administrator’s machine and verify each downloaded version before running
it. See [Installer signing](restricted-installer-signing.md) for the exact
command and PatchDeck server configuration.

## Standard

The optional Standard profile prepares the `patchdeck` account, authorizes its
public key, and verifies that the standard `sudo` group requires the account’s
password. Keep your administrator session open. Select `standard` as the
declaration’s `profile` and provide the SSH public key as `public_key` with
`"version": 1`. The private key stays in the client or in PatchDeck’s existing
encrypted credential field.

```sh
sudo sh patchdeck-installer.sh install-standard --dry-run < patchdeck-host.json
sudo sh patchdeck-installer.sh install-standard --confirm < patchdeck-host.json
sudo passwd patchdeck
```

Set a password only when one is needed for the dedicated account. Use it as the
sudo credential in PatchDeck, then scan the host. Membership in `sudo` permits
full administrative access. The installer leaves the host’s SSH policy in place.

## Restricted

1. Select **Restricted** in **Add Host**, choose a login key and save. PatchDeck
   detects the SSH server key without logging in and keeps it pending.
   Compare the displayed fingerprint with the corresponding server key from a
   trusted administrator session, then approve it. If discovery could not
   reach SSH, use **Fetch host key**. Existing Standard hosts can start a
   conversion from their details page.
2. Open **Pending Setup** and download the installer and this host's
   `patchdeck-host.json`. Clicking the installer opens the setup commands.
   The shield icon downloads the signature for optional, recommended manual
   verification. PatchDeck still verifies the configured installer signature.
3. Keep your existing administrator session open. On the host, replace
   `SOURCE_IP` with the source address the host sees for PatchDeck's SSH
   connection. Use the dry run to review the plan before confirming it.

   ```sh
   sudo sh patchdeck-installer.sh install-restricted --dry-run SOURCE_IP < patchdeck-host.json
   sudo sh patchdeck-installer.sh install-restricted --confirm SOURCE_IP < patchdeck-host.json
   ```

4. Select **Verify connection** in PatchDeck. Verification compares the pinned
   SSH host key and the installed helper with the signed installer. Failed
   verification leaves the host in **Pending Setup**. A successful conversion
   replaces the saved credentials with the Restricted SSH key.
5. Run **Scan** and review the plan before the first **Apply**. Restricted
   upgrades already installed packages, preserves held-back updates, and leaves
   reboots to the administrator. Package maintainer scripts may restart the
   services they manage.

Review existing groups, extra authorized keys, custom SSH rules or privilege
conflicts reported by the installer before continuing. The Restricted worker
uses the current SSH listener, a fixed command dispatcher, and two systemd units.

## Cancel Pending Setup

In host details, expand **Cancel Restricted setup**. This changes PatchDeck
only: it never runs commands on the host. If you installed the policy, follow
**Remove host onboarding** below first and confirm restoration succeeded.
If you only ran a dry run, no uninstall is needed.

- **Existing host:** verify the original login works before confirming. Cancelling
  drops only the staged credentials and restores Standard mode. Previous credentials,
  settings and history remain; scheduled operations can resume immediately.
- **New host:** **Discard pending host** removes the new entry and its credentials.
  Remove direct schedule references first. Entries with scan history cannot be
  discarded this way.

The action is available without the installer download, but only while setup
is pending. It cannot downgrade a verified Restricted host.

## Remove host onboarding

Use the same verified installer version as the original installation. Review the
plan and wait for any active run or service-account session to finish before
confirming removal.

```sh
sudo sh patchdeck-installer.sh uninstall-restricted --dry-run
sudo sh patchdeck-installer.sh uninstall-restricted --confirm
```

For a Standard installation, use `uninstall-standard` with the same flags.
Restricted uninstall asks for `--restore-sudo` when the original account had
broad `sudo` group membership. Confirm that restoration only after reviewing
the plan. Review any data or settings the installer reports as changed before
retrying. Use host snapshots or package recovery procedures if you need to
revert package upgrades.
