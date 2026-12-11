# PatchDeck 2.13.6 - Docker ARM64 per Raspberry Pi

Questa release contiene i sorgenti necessari alla build Docker, non un'immagine
precompilata da importare con `docker load`. Non serve Go sul Raspberry:
il compilatore viene eseguito nello stage Docker di build.

## Requisiti

- Raspberry con sistema operativo e userspace a 64 bit: `uname -m` deve mostrare
  `aarch64`; su Raspberry Pi OS / Debian `dpkg --print-architecture` deve mostrare
  `arm64`. Un sistema `armhf` a 32 bit non e' supportato da questa release.
- Docker Engine, plugin Docker Compose v2 e Buildx installati e funzionanti.
  Verificare con `docker version`, `docker compose version`, `docker buildx version`.
  Il Dockerfile usa `start-interval`: serve Docker Engine 25 o successivo.
- Accesso Internet per scaricare immagini base e moduli Go durante la prima build.
- `openssl` sul Raspberry per generare la chiave della nuova installazione.

## Installazione sul Raspberry

Estrarre lo ZIP Docker e aprire la directory `patchdeck-docker`:

```bash
cd patchdeck-docker
uname -m
dpkg --print-architecture

# Solo per una NUOVA installazione: non sovrascrive un .env esistente.
(umask 077; set -C; printf 'PATCHDECK_MASTER_KEY=%s\nPUID=%s\nPGID=%s\nTZ=Europe/Rome\n' "$(openssl rand -hex 32)" "$(id -u)" "$(id -g)" > .env)

docker compose -f docker-compose.arm64.yml config --quiet
docker compose -f docker-compose.arm64.yml build --pull
docker compose -f docker-compose.arm64.yml up -d
docker compose -f docker-compose.arm64.yml ps
docker compose -f docker-compose.arm64.yml logs --tail=100
```

Aprire `https://IP_DEL_RASPBERRY:6070`, accettare il certificato autofirmato e
creare il primo account amministratore. Il servizio usa HTTPS per impostazione
predefinita. Con un reverse proxy che termina TLS, aggiungere
`PATCHDECK_TLS=false` al `.env` e configurare l'upstream HTTP sulla porta 6070.

La chiave nel `.env` cifra le credenziali SSH: conservarla insieme al backup di
`data/`. Se si migra un'installazione, riutilizzare la sua chiave e il suo `data/`,
copiato a container fermo; non generare una nuova chiave per un database esistente.
L'entrypoint assegna la proprieta' di `data/` al PUID/PGID configurato.

## Verifica

```bash
docker image inspect patchdeck:2.13.6-arm64 --format '{{.Os}}/{{.Architecture}}'
docker compose -f docker-compose.arm64.yml exec -T patchdeck /app/patchdeck healthcheck
docker inspect patchdeck --format '{{.State.Health.Status}}'

# Test isolato su volume temporaneo: nessun accesso alle macchine dell'homelab.
sh deploy/smoke-docker.sh patchdeck:2.13.6-arm64
```

Attesi: `linux/arm64`, healthcheck con exit code 0 e stato `healthy`.
Lo smoke test controlla avvio, SQLite, HTTPS, HTTP, UID/GID personalizzati,
riavvio e persistenza del volume, poi elimina solo le proprie risorse temporanee.

## Build ARM64 da un'altra macchina Linux

Un builder x86 deve supportare l'emulazione ARM64 per i comandi Alpine dello stage
runtime. La compilazione Go usa invece l'architettura nativa del builder.

```bash
docker buildx build --platform linux/arm64 --load -t patchdeck:2.13.6-arm64 .
docker save -o patchdeck-2.13.6-arm64.tar patchdeck:2.13.6-arm64
```

Trasferire il TAR al Raspberry e usare `docker load -i patchdeck-2.13.6-arm64.tar`,
poi `docker compose -f docker-compose.arm64.yml up -d --no-build`.

## Pubblicazione multiarch (pacchetto sorgenti completo)

Il workflow GitHub verifica test Go e avvio del container su runner nativi AMD64
e ARM64. Al push di un tag `v*`, pubblica entrambe le architetture nel GHCR del
proprietario del repository. E' necessario caricare i sorgenti nel proprio fork
e abilitare Actions. Queste modifiche locali non aggiornano il registry originale.
Il workflow Forgejo originale rimane specifico dell'infrastruttura dell'autore.

Il Dockerfile usa BUILDPLATFORM, TARGETOS e TARGETARCH per compilare Go senza CGO,
copia anche go.sum e garantisce permessi eseguibili all'entrypoint anche da ZIP.
Riferimento: https://docs.docker.com/build/building/multi-platform/

## Stato della verifica di questa consegna

Controllati staticamente Dockerfile, Compose, workflow, script e contenuto ZIP.
Build Docker, test Go e avvio ARM64 non eseguiti nell'ambiente di preparazione:
Docker e Go non sono disponibili. Gli script e la CI inclusi permettono di
eseguire queste verifiche sul Raspberry o su GitHub prima dell'uso operativo.
