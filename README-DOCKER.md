# PatchDeck 2.13.6 - Docker AMD64 e ARM64

Un unico `docker-compose.yml` per PC/server AMD64 e Raspberry Pi ARM64.
Docker costruisce localmente l'immagine per l'architettura dell'host: non serve
impostare `platform` o modificare il file. Non viene creata un'immagine contenente
entrambe le architetture; ogni utente costruisce quella adatta alla propria macchina.
La release ZIP contiene il contesto di build, non un'immagine precompilata.
Il compilatore Go viene eseguito nello stage Docker: non va installato sull'host.

## Requisiti

- Linux AMD64 oppure ARM64. Sul Raspberry: sistema e userspace a 64 bit;
  `uname -m` deve mostrare `aarch64` e `dpkg --print-architecture` deve mostrare
  `arm64`. ARM a 32 bit (`armhf`) non e' supportato da questa release.
- Docker Engine 25 o successivo (healthcheck con start-interval), Docker Compose
  v2 aggiornato e Buildx. Verificare con `docker version`, `docker compose version`
  e `docker buildx version`.
- Internet per immagini base e moduli Go; `openssl` per generare la chiave.

## Installazione

Clonare il proprio fork ed entrare nella sua directory, oppure estrarre lo ZIP
Docker ed entrare in `patchdeck-docker`. I comandi sono identici su AMD64 e ARM64.

```bash
# Solo per una NUOVA installazione: non sovrascrive un .env esistente.
(umask 077; set -C; printf 'PATCHDECK_MASTER_KEY=%s\nPUID=%s\nPGID=%s\nTZ=Europe/Rome\n' "$(openssl rand -hex 32)" "$(id -u)" "$(id -g)" > .env)

docker compose config --quiet
docker compose build --pull
docker compose up -d --no-build --pull never
docker compose ps
docker compose logs --tail=100
```

In alternativa, per costruire e avviare con un solo comando:

```bash
docker compose up -d --build
```

`pull_policy: build` indica di costruire l'immagine dai sorgenti locali anziche'
cercarla su un registry. L'immagine locale si chiama `patchdeck:2.13.6-local`.
L'architettura viene scelta automaticamente da Docker (in assenza di override
esterni come DOCKER_DEFAULT_PLATFORM).

Aprire `https://IP_DEL_SERVER:6070`, accettare il certificato autofirmato e creare
il primo account amministratore. Per un reverse proxy che termina TLS, aggiungere
`PATCHDECK_TLS=false` al `.env` e configurare l'upstream HTTP sulla porta 6070.

## Dati e aggiornamenti

`data/` contiene il database e i certificati. La chiave nel `.env` cifra le
credenziali SSH: conservarla con il backup, senza caricarla su GitHub.
Per migrare, copiare `data/` a container fermo e mantenere la chiave originale.
L'entrypoint assegna la proprieta' di `data/` al PUID/PGID configurato.
Per aggiornare, sostituire i sorgenti mantenendo `.env` e `data/`, poi ripetere
`docker compose up -d --build`.

## Verifica manuale

```bash
docker image inspect patchdeck:2.13.6-local --format '{{.Os}}/{{.Architecture}}'
docker compose exec -T patchdeck /app/patchdeck healthcheck
docker inspect patchdeck --format '{{.State.Health.Status}}'
sh deploy/smoke-docker.sh patchdeck:2.13.6-local
```

Attesi: `linux/amd64` o `linux/arm64` in base all'host, healthcheck con exit code 0
e stato `healthy`. Lo smoke test usa un volume temporaneo senza contattare gli
host dell'homelab; controlla HTTPS, HTTP, SQLite, UID/GID, riavvio e persistenza,
poi elimina le proprie risorse temporanee.

## Nessuna build automatica su GitHub

Non ci sono workflow GitHub o Forgejo per costruire o pubblicare immagini.
Push, pull request e tag non avviano build. La build e la verifica sono locali.
Il Dockerfile usa BUILDPLATFORM, TARGETOS e TARGETARCH per compilare Go senza CGO.

## Stato della verifica

Controllati staticamente configurazione, riferimenti e integrita' dello ZIP.
Build Docker, test Go e avvio non eseguiti nell'ambiente di preparazione, dove
Docker e Go non sono disponibili. Eseguire i controlli sopra prima dell'uso operativo.
