#!/bin/sh
# Isolated smoke test. Never connects to homelab hosts or uses production data.
set -eu
image=${1:-theaccountofteo997/patchdeck:latest}
name="patchdeck-smoke-$$"
volume="$name-data"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker volume create "$volume" >/dev/null
key=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
wait_ready() {
  attempt=0
  while [ "$attempt" -lt 60 ]; do
    if docker exec "$name" /app/patchdeck healthcheck >/dev/null 2>&1; then
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 2
  done
  docker logs "$name"
  echo 'Container did not become healthy' >&2
  return 1
}
for tls in true false; do
  docker run -d --name "$name" \
    -e PATCHDECK_MASTER_KEY="$key" -e PATCHDECK_TLS="$tls" \
    -e PUID=1234 -e PGID=1234 -v "$volume:/data" "$image" >/dev/null
  wait_ready
  docker exec "$name" sh -ec 'test -s /data/patchdeck.db; test "$(stat -c %u /data/patchdeck.db)" = 1234'
  if [ "$tls" = true ]; then
    docker exec "$name" sh -ec 'test -s /data/tls/cert.pem; test -s /data/tls/key.pem'
  fi
  # A marker checks that the same volume survives restart/recreation.
  if [ "$tls" = true ]; then
    docker exec "$name" sh -ec 'echo persisted > /data/smoke-marker'
  else
    docker exec "$name" sh -ec 'test "$(cat /data/smoke-marker)" = persisted'
  fi
  docker restart "$name" >/dev/null
  wait_ready
  docker rm -f "$name" >/dev/null
done
echo 'PASS: startup, HTTPS, HTTP, UID/GID, SQLite, restart and volume persistence'
