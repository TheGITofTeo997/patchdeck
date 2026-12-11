<p align="center">
  <img src="api/cmd/server/spikeassets/logo.png" alt="PatchDeck" width="96" height="96" />
</p>

<h1 align="center">PatchDeck</h1>

<p align="center">
  Una dashboard self-hosted per aggiornare le macchine del tuo homelab via SSH.<br />
  Debian · Ubuntu · Proxmox · Docker AMD64 e ARM64
</p>

<p align="center">
  <a href="#installazione">Installazione</a> ·
  <a href="#configurazione">Configurazione</a> ·
  <a href="#aggiornamento">Aggiornamento</a> ·
  <a href="README-DOCKER.md">Guida Docker</a>
</p>

![Dashboard PatchDeck](docs/screenshots/dashboard-dark-desktop.png)

PatchDeck controlla gli aggiornamenti disponibili, applica le patch, gestisce i
riavvii e pianifica le operazioni su server raggiungibili via SSH. Non richiede
l'installazione di un agente dedicato sulle macchine gestite.

Questo repository, [theaccountofteo997/patchdeck](https://github.com/theaccountofteo997/patchdeck),
deriva dal progetto originale di [roydufek](https://github.com/roydufek/patchdeck)
e adatta il deployment Docker alla build locale su **AMD64 e ARM64**, incluso
Raspberry Pi con sistema operativo a 64 bit.

## Funzionalità

- Scansione degli aggiornamenti e applicazione tramite `apt-get dist-upgrade`.
- Operazioni su singoli host o gruppi, con output in tempo reale.
- Rilevamento dei riavvii necessari e dei servizi da riavviare.
- Pianificazione delle scansioni e degli aggiornamenti.
- Tag, filtri, cronologia delle attività e notifiche.
- Autenticazione SSH con chiave dedicata di PatchDeck, chiave importata o password.
- Approvazione delle chiavi SSH degli host prima della connessione.
- Accesso locale con TOTP opzionale, SSO OIDC e token API.
- Credenziali SSH cifrate nel database con AES-256-GCM.

Ogni VM o container LXC va aggiunto come host separato: aggiornare il nodo Proxmox
non aggiorna automaticamente i sistemi ospitati.

## Docker: un Compose per AMD64 e ARM64

Il repository include un solo [`docker-compose.yml`](docker-compose.yml).
Docker costruisce l'immagine per l'architettura della macchina su cui viene
eseguito: non occorre scegliere un Compose diverso per il Raspberry.

Il nome dell'immagine locale è:

```text
theaccountofteo997/patchdeck:latest
```

La configurazione usa `build` e `pull_policy: build`: l'utente costruisce l'immagine
dai sorgenti. Il nome identifica la build locale; non presuppone che l'immagine
sia pubblicata su Docker Hub. Il repository non esegue build o pubblicazioni
automatiche tramite GitHub Actions o Forgejo.

## Requisiti

- Host Linux **AMD64** o **ARM64**.
- Docker Engine **25 o successivo**, Docker Compose v2 aggiornato e Buildx.
- Git per clonare il repository e OpenSSL per generare il segreto iniziale.
- Accesso Internet durante la build per scaricare immagini base e dipendenze Go.
- Accesso SSH alle macchine gestite e privilegi sufficienti per gli aggiornamenti.

Sul Raspberry servono kernel e userspace a 64 bit. Verifica con:

```bash
uname -m
dpkg --print-architecture
```

Su Raspberry Pi OS / Debian sono attesi rispettivamente `aarch64` e `arm64`.
Questa configurazione non supporta sistemi ARM a 32 bit (`armhf`).
Non occorre installare Go o Node.js sull'host: la compilazione avviene in Docker.

## Installazione

### 1. Scarica i sorgenti

```bash
git clone https://github.com/theaccountofteo997/patchdeck.git
cd patchdeck
```

In alternativa, scarica [`releases/patchdeck-2.13.6-docker.zip`](releases/patchdeck-2.13.6-docker.zip),
estrailo ed entra nella cartella `patchdeck-docker`.
Lo ZIP contiene tutti i file necessari alla build, non un'immagine precompilata.
I passaggi successivi sono gli stessi.

### 2. Crea la configurazione

Per una **nuova installazione**, genera una chiave casuale e salva gli ID del tuo
utente. Il comando evita di sovrascrivere un `.env` già presente:

```bash
(
  set -eu
  umask 077
  set -C
  master_key=$(openssl rand -hex 32)
  printf 'PATCHDECK_MASTER_KEY=%s\nPUID=%s\nPGID=%s\nTZ=Europe/Rome\n' \
    "$master_key" "$(id -u)" "$(id -g)" > .env
)
```

Conserva `PATCHDECK_MASTER_KEY`: serve a decifrare le credenziali salvate.
Se migri un database esistente, devi riutilizzare la sua chiave originale.

### 3. Costruisci e avvia

```bash
docker compose config --quiet
docker compose up -d --build
docker compose ps
docker compose logs --tail=100
```

La prima build può richiedere diversi minuti, soprattutto su Raspberry Pi.

### 4. Apri la dashboard

Visita **`https://IP_DEL_SERVER:6070`** e crea il primo account amministratore.
Il certificato iniziale è autofirmato: il browser mostrerà un avviso.

Aggiungi gli host dalla dashboard. Per usare la chiave generata da PatchDeck,
copia la chiave pubblica da **Settings → SSH key** nel file `authorized_keys`
dell'utente remoto, quindi verifica e approva il fingerprint dell'host.

## Configurazione

Le seguenti variabili possono essere impostate nel `.env` e sono già collegate
all'ambiente del container dal Compose incluso:

| Variabile | Default nel Compose | Utilizzo |
| --- | --- | --- |
| `PATCHDECK_MASTER_KEY` | Obbligatoria | Segreto casuale di almeno 32 caratteri per cifrare le credenziali. |
| `PUID` | `1000` | UID con cui viene eseguito PatchDeck. |
| `PGID` | `1000` | GID con cui viene eseguito PatchDeck. |
| `TZ` | `Europe/Rome` | Fuso orario delle operazioni pianificate. |
| `PATCHDECK_TLS` | `true` | HTTPS integrato; impostare `false` dietro un reverse proxy che termina TLS. |

La porta pubblicata è `6070`. Per cambiarla sull'host, modifica la parte sinistra
di `6070:6070` in `docker-compose.yml`.

Per configurazioni avanzate aggiungi le variabili nella sezione `environment`
del Compose. Tra quelle disponibili:

| Variabile | Default applicativo | Utilizzo |
| --- | --- | --- |
| `PATCHDECK_SSH_TIMEOUT_SECONDS` | `20` | Timeout della connessione SSH. |
| `PATCHDECK_EXEC_TIMEOUT_SECONDS` | `600` | Durata massima dei comandi remoti. |
| `PATCHDECK_CONNECTIVITY_TIMEOUT_SECONDS` | `15` | Timeout del controllo di raggiungibilità. |
| `PATCHDECK_BULK_CONCURRENCY` | `4` | Numero massimo di host elaborati contemporaneamente. |
| `PATCHDECK_APPLY_STAGGER_SECONDS` | `0` | Intervallo minimo fra l'avvio degli aggiornamenti sui vari host. |
| `PATCHDECK_APPRISE_URL` | Non impostata | Destinazione predefinita delle notifiche. |

Inserire una variabile soltanto nel `.env` non la passa automaticamente al
container: deve essere referenziata dal Compose.

### Reverse proxy

Con Traefik, Caddy o Nginx Proxy Manager che gestiscono HTTPS, aggiungi nel `.env`:

```dotenv
PATCHDECK_TLS=false
```

Configura il proxy verso `http://IP_DEL_SERVER:6070` e accedi alla dashboard
tramite l'URL HTTPS del proxy. I cookie di sessione richiedono HTTPS nel browser.
Ricrea il servizio dopo le modifiche con `docker compose up -d`.

## Verifica e gestione

```bash
# Stato e healthcheck
docker compose ps
docker compose exec -T patchdeck /app/patchdeck healthcheck

# Architettura effettiva dell'immagine
docker image inspect theaccountofteo997/patchdeck:latest --format '{{.Os}}/{{.Architecture}}'

# Log e arresto
docker compose logs -f --tail=100
docker compose down
```

Per un test isolato di HTTPS, HTTP, SQLite, UID/GID, riavvio e persistenza:

```bash
sh deploy/smoke-docker.sh theaccountofteo997/patchdeck:latest
```

Il test usa risorse temporanee e non contatta gli host dell'homelab.
La build e l'avvio su entrambe le architetture devono essere verificati
nell'ambiente dell'utente; i controlli statici non sostituiscono questi test.

## Aggiornamento

Esegui prima un backup di `.env` e `data/`, poi aggiorna i sorgenti e ricostruisci:

```bash
git pull --ff-only
docker compose build --pull
docker compose up -d --no-build --pull never
docker compose ps
```

Se usi lo ZIP, estrai i nuovi file mantenendo il tuo `.env` e la directory `data/`,
poi esegui gli stessi comandi Docker. Non rigenerare la master key.

## Backup e credenziali

Il volume `./data:/data` conserva database, certificati e stato dell'applicazione.
Per una copia coerente, ferma il servizio, salva `.env` e tutta `data/`, poi riavvia:

```bash
docker compose stop
# Copia .env e data/ nella tua destinazione di backup protetta.
docker compose start
```

Non caricare `.env`, chiavi private o `data/` su GitHub. Usa credenziali dedicate
a PatchDeck e abilita la 2FA; mantieni la dashboard su una rete fidata o VPN.
La cifratura del database non protegge le chiavi da chi compromette il server
che esegue l'applicazione: PatchDeck deve poterle decifrare per collegarsi.

## Crediti e licenza

Applicativo originale: [roydufek/patchdeck](https://github.com/roydufek/patchdeck).
Questo fork adatta il deployment Docker e la documentazione per
`theaccountofteo997/patchdeck`, con Compose unico e build locale AMD64/ARM64.

Distribuito secondo la [licenza MIT](LICENSE). I riferimenti di copyright
dell'autore originale sono mantenuti nel file di licenza.
