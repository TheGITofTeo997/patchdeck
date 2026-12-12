#!/bin/sh
set -eu
export LC_ALL=C
cd /root
test "$(. /etc/os-release && printf '%s' "$ID")" = ubuntu
test "$(ps -p 1 -o comm=)" = systemd
test "$(cat /run/systemd/container)" = docker
test -e /.dockerenv
test ! -e /etc/patchdeck-restricted
test ! -e /etc/apt/sources.list.d/patchdeck-lab.list
printf '127.0.0.1 %s\n' "$(hostname)" >> /etc/hosts
systemctl start ssh.service
ssh-keygen -Y verify -f trusted-signers -I patchdeck-release -n patchdeck-installer \
  -s installer.sh.sig < installer.sh
ssh-keygen -q -t ecdsa -b 384 -N '' -f /root/lab-key
printf '{"version":1,"profile":"restricted","public_key":"%s"}\n' \
  "$(cat /root/lab-key.pub)" > /root/host.json

repo=/srv/patchdeck-lab-apt
mkdir -m 755 "$repo"
make_package() {
    package=$1
    package_version=$2
    destination=$3
    dependency=${4:-}
    root=$(mktemp -d)
    lfile=${package}_${package_version}_all.deb
    mkdir "$root/DEBIAN"
    {
        printf 'Package: %s\nVersion: %s\nArchitecture: all\n' "$package" "$package_version"
        printf 'Maintainer: PatchDeck Lab <lab@example.invalid>\nDescription: Disposable local APT fixture\n'
        if [ -n "$dependency" ]; then printf 'Depends: %s\n' "$dependency"; fi
    } > "$root/DEBIAN/control"
    dpkg-deb --build --root-owner-group "$root" "$destination/$lfile" >/dev/null
    rm "$root/DEBIAN/control"
    rmdir "$root/DEBIAN" "$root"
    if [ "$destination" = "$repo" ]; then
        {
            dpkg-deb -f "$destination/$lfile"
            printf 'Filename: ./%s\n' "$lfile"
            printf 'Size: %s\n' "$(stat -c '%s' "$destination/$lfile")"
            printf 'SHA256: %s\n\n' "$(sha256sum "$destination/$lfile" | cut -d ' ' -f 1)"
        } >> "$repo/Packages"
    fi
}
for name in upgrade held requires; do make_package "patchdeck-lab-$name" 1 /root; done
make_package patchdeck-lab-upgrade 2 "$repo"
make_package patchdeck-lab-held 2 "$repo"
make_package patchdeck-lab-requires 2 "$repo" patchdeck-lab-new
make_package patchdeck-lab-new 1 "$repo"
(
    cd "$repo"
    gzip -n -c Packages > Packages.gz
    printf 'Date: %s\nArchitectures: amd64 all\nSHA256:\n' "$(date -Ru)"
    for index in Packages Packages.gz; do
        printf ' %s %s %s\n' "$(sha256sum "$index" | cut -d ' ' -f 1)" "$(stat -c '%s' "$index")" "$index"
    done
) > "$repo/Release"
dpkg -i /root/patchdeck-lab-*_1_all.deb >/dev/null
apt-mark hold patchdeck-lab-held >/dev/null
if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
    mv /etc/apt/sources.list.d/ubuntu.sources /root/ubuntu.sources.fixture-baseline
fi
printf 'deb [trusted=yes] file:%s ./\n' "$repo" > /etc/apt/sources.list.d/patchdeck-lab.list

printf '%s\n' 'Defaults rootpw' > /etc/sudoers.d/27-patchdeck-lab-rootpw
chmod 0440 /etc/sudoers.d/27-patchdeck-lab-rootpw
sudo_baseline=$(sha256sum /etc/sudoers.d/27-patchdeck-lab-rootpw)
printf 'Match User patchdeck\n    PermitTTY yes\n' > /etc/ssh/sshd_config.d/27-patchdeck-lab-conflict.conf
if sh installer.sh install-restricted --confirm 127.0.0.1 < /root/host.json > /root/ssh-conflict.out 2>&1; then
    printf '%s\n' 'Conflicting pre-existing SSH policy was changed.' >&2
    exit 1
fi
grep -q 'existing SSH Match may affect patchdeck' /root/ssh-conflict.out
! id patchdeck >/dev/null 2>&1
rm /etc/ssh/sshd_config.d/27-patchdeck-lab-conflict.conf

sh installer.sh install-restricted --dry-run 127.0.0.1 < /root/host.json
sh installer.sh install-restricted --confirm 127.0.0.1 < /root/host.json
manifest_before=$(stat -c '%y' /etc/patchdeck-restricted/files.json)
reloads_before=$(journalctl -q -u ssh.service --grep='Reloading|Reloaded|SIGHUP' --no-pager -o cat | cksum)
sh installer.sh install-restricted --confirm 127.0.0.1 < /root/host.json
test "$manifest_before" = "$(stat -c '%y' /etc/patchdeck-restricted/files.json)"
test "$reloads_before" = "$(journalctl -q -u ssh.service --grep='Reloading|Reloaded|SIGHUP' --no-pager -o cat | cksum)"
test -z "$(ls -A /var/lib/patchdeck-restricted/runs)"
printf '127.0.0.1 %s\n' "$(cat /etc/ssh/ssh_host_ed25519_key.pub)" > /root/lab-known-hosts
lab_ssh() {
    timeout "${LAB_SSH_TIMEOUT:-120}" ssh -i /root/lab-key -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile=/root/lab-known-hosts -o HostKeyAlgorithms=ssh-ed25519 \
        -o ConnectTimeout=5 patchdeck@127.0.0.1 "$@"
}
helper_digest=$(sed -n 's/^# patchdeck-helper-amd64-sha256: //p' /root/installer.sh)
test "${#helper_digest}" -eq 64
readiness=$(printf '{"version":1}\n' | lab_ssh status)
printf '%s' "$readiness" | grep -q "\"helper_sha256\":\"$helper_digest\""
if lab_ssh id > /root/arbitrary.out 2>&1; then
    printf '%s\n' 'Unexpected arbitrary SSH command success' >&2
    exit 1
fi
if lab_ssh </dev/null > /root/shell.out 2>&1; then
    printf '%s\n' 'Unexpected interactive shell success' >&2
    exit 1
fi
if sftp -b /dev/null -i /root/lab-key -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile=/root/lab-known-hosts -o HostKeyAlgorithms=ssh-ed25519 \
    patchdeck@127.0.0.1 > /root/sftp.out 2>&1; then
    printf '%s\n' 'Unexpected SFTP success' >&2
    exit 1
fi
run_id=00000000000000000000000000000091
status_id=00000000000000000000000000000092
request() { printf '{"version":1,"run_id":"%s"}\n' "$2" | lab_ssh "$1"; }
report=$(request scan "$run_id")
printf '%s\n' "$report"
if ! printf '%s' "$report" | grep -q '"state":"succeeded"'; then
    request log "$run_id"
    apt-get update
    apt-get --simulate --no-remove -o APT::Get::Upgrade-Allow-New=false upgrade
    exit 1
fi
printf '%s' "$report" | grep -q '"upgradable":\["patchdeck-lab-upgrade"\]'
printf '%s' "$report" | grep -q '"held_back":\["patchdeck-lab-held","patchdeck-lab-requires"\]'
printf '%s\n' 'DPkg::Pre-Invoke { "touch /run/patchdeck-lab-applying; sleep 12"; };' \
    > /etc/apt/apt.conf.d/99-patchdeck-lab-pause
LAB_SSH_TIMEOUT=4 request apply "$status_id" > /root/apply.out 2>&1 &
client=$!
attempt=0
while [ ! -e /run/patchdeck-lab-applying ]; do
    attempt=$((attempt + 1))
    test "$attempt" -lt 20 || { cat /root/apply.out; exit 1; }
    sleep 0.1
done
running=$(request status "$status_id")
printf '%s' "$running" | grep -q '"state":"running"'
busy_id=00000000000000000000000000000093
busy=$(request scan "$busy_id")
printf '%s' "$busy" | grep -q '"state":"busy"'
if sh installer.sh uninstall-restricted --confirm > /root/active-uninstall.out 2>&1; then
    printf '%s\n' 'Uninstall succeeded during a running operation.' >&2
    exit 1
fi
if wait "$client"; then
    printf '%s\n' 'Apply returned to the original client unexpectedly.' >&2
    exit 1
else
    test "$?" -eq 124
fi
attempt=0
while :; do
    result=$(request status "$status_id")
    if printf '%s' "$result" | grep -q '"state":"succeeded"'; then break; fi
    attempt=$((attempt + 1))
    test "$attempt" -lt 35 || { printf '%s\n' "$result"; exit 1; }
    sleep 0.5
done
printf '%s\n' "$result"
printf '%s' "$result" | grep -q '"state":"succeeded"'
test "$(request status "$status_id")" = "$result"
request log "$status_id" | grep -q '"log":'
version() { dpkg-query -W -f='${Version}' "patchdeck-lab-$1"; }
test "$(version upgrade)" = 2
test "$(version held)" = 1
test "$(version requires)" = 1
if version new >/dev/null 2>&1; then
    printf '%s\n' 'Unexpected new package installation' >&2
    exit 1
fi
sleep 10
sh installer.sh uninstall-restricted --confirm
sh installer.sh uninstall-restricted --confirm
! id patchdeck >/dev/null 2>&1
test "$(sha256sum /etc/sudoers.d/27-patchdeck-lab-rootpw)" = "$sudo_baseline"
printf '%s\n' 'Ubuntu systemd/SSH/APT fixture passed: upgrade applied after reconnect, held packages preserved, new dependency absent, overlapping scan and active uninstall refused.'

if [ -x /root/patchdeck-app ] && [ -x /root/app-smoke ]; then
    make_package patchdeck-lab-upgrade 3 "$repo"
    (
        cd "$repo"
        gzip -n -c Packages > Packages.gz
        printf 'Date: %s\nArchitectures: amd64 all\nSHA256:\n' "$(date -Ru)"
        for index in Packages Packages.gz; do
            printf ' %s %s %s\n' "$(sha256sum "$index" | cut -d ' ' -f 1)" "$(stat -c '%s' "$index")" "$index"
        done
    ) > "$repo/Release"
    cut -d ' ' -f 2- /root/trusted-signers > /root/installer-signing.pub
    export PATCHDECK_HOST_INSTALLER_PATH=/root/installer.sh
    export PATCHDECK_HOST_INSTALLER_PUBLIC_KEY_PATH=/root/installer-signing.pub
    export PATCHDECK_DB_PATH=/root/fixture.db PATCHDECK_TLS=false
    export PATCHDECK_MASTER_KEY="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    /root/patchdeck-app > /root/app-fixture.log 2>&1 &
    app=$!
    trap 'kill "$app" 2>/dev/null || true' EXIT
    if ! /root/app-smoke; then
        tail -n 40 /root/app-fixture.log
        exit 1
    fi
    kill "$app"
    wait "$app" || true
    trap - EXIT
    sleep 10
    sh installer.sh uninstall-restricted --confirm
fi

if [ "${PATCHDECK_FIXTURE_STANDARD:-1}" = 1 ]; then
    rm /etc/sudoers.d/27-patchdeck-lab-rootpw
    sed 's/"restricted"/"standard"/' /root/host.json > /root/standard.json
    sh installer.sh install-standard --dry-run < /root/standard.json
    ! id patchdeck >/dev/null 2>&1
    sh installer.sh install-standard --confirm < /root/standard.json
    sh installer.sh install-standard --confirm < /root/standard.json
    test "$(lab_ssh id -un)" = patchdeck
    if lab_ssh sudo -k -n /usr/bin/id -u >/root/standard-sudo.out 2>&1; then
        printf '%s\n' 'Standard sudo unexpectedly accepted a passwordless request.' >&2
        exit 1
    fi
    fixture_password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    printf 'patchdeck:%s\n' "$fixture_password" | chpasswd
    test "$(printf '%s\n' "$fixture_password" | lab_ssh "sudo -k -S -p '' /usr/bin/id -u")" = 0
    unset fixture_password
    sleep 10
    touch /home/patchdeck/lab-manual-data
    if sh installer.sh uninstall-standard --confirm > /root/standard-drift.out 2>&1; then
        printf '%s\n' 'Standard uninstall removed a home containing extra data.' >&2
        exit 1
    fi
    test -f /home/patchdeck/lab-manual-data
    mkdir -m 700 /root/preserved-fixture-home /root/preserved-fixture-ssh
    find /home/patchdeck -mindepth 1 -maxdepth 1 ! -name .ssh \
        -exec mv -- {} /root/preserved-fixture-home/ \;
    find /home/patchdeck/.ssh -mindepth 1 -maxdepth 1 ! -name authorized_keys \
        -exec mv -- {} /root/preserved-fixture-ssh/ \;
    sh installer.sh uninstall-standard --dry-run
    sh installer.sh uninstall-standard --confirm
    sh installer.sh uninstall-standard --confirm
    ! id patchdeck >/dev/null 2>&1
    test -f /root/preserved-fixture-home/lab-manual-data
    printf '%s\n' 'Standard fixture passed: ordinary SSH works; sudo requires the account password; repeat install and uninstall are safe.'

    useradd -M -U -d /home/patchdeck -s /bin/bash patchdeck
    install -d -m 700 -o patchdeck -g patchdeck /home/patchdeck /home/patchdeck/.ssh
    keys=/home/patchdeck/.ssh/authorized_keys
    printf '%s\n' '# Initial administrator comment' > "$keys"
    chown root:patchdeck "$keys"
    chmod 0640 "$keys"
    ssh-keygen -q -t ed25519 -N '' -f /root/lab-extra-key
    cat /root/lab-extra-key.pub >> "$keys"
    extra_baseline=$(sha256sum "$keys")
    if sh installer.sh install-standard --confirm < /root/standard.json > /root/standard-conflict.out 2>&1; then
        printf '%s\n' 'Standard setup adopted an unmanaged extra SSH key.' >&2
        exit 1
    fi
    test "$(sha256sum "$keys")" = "$extra_baseline"
    test ! -e /etc/patchdeck-standard
    sed -i '$d' "$keys"
    chown root:patchdeck "$keys"
    chmod 0640 "$keys"
    key_baseline=$(sha256sum "$keys")
    key_permissions=$(stat -c '%u:%g %a' "$keys")
    sh installer.sh install-standard --confirm < /root/standard.json
    sh installer.sh uninstall-standard --confirm
    test "$(sha256sum "$keys")" = "$key_baseline"
    test "$(stat -c '%u:%g %a' "$keys")" = "$key_permissions"
    test "$(id -Gn patchdeck)" = patchdeck
    printf '%s\n' 'Existing Standard fixture passed: extra keys need review; uninstall preserved the original file, permissions, account and group.'
fi
