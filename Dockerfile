# syntax=docker/dockerfile:1.7

# --- Build backend ---
# The frontend is server-rendered by the Go binary (html/template + HTMX, assets embedded),
# so there is no Node/Vite build stage as of v2.0.0 — the whole JS toolchain is gone.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS api-build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
RUN apk add --no-cache git
COPY api/go.mod api/go.sum ./api/
RUN cd api && go mod download
COPY api ./api
RUN cd api && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags='-s -w' -o /out/patchdeck ./cmd/server

# --- Final runtime image ---
# Plain Alpine — no python/Apprise. Notifications are delivered natively by the Go
# binary, so the runtime carries no interpreter (and none of its CVE surface).
FROM alpine:3.22
WORKDIR /app

# ca-certificates-bundle: the CA file Go reads for outbound HTTPS (notifications, OIDC). su-exec:
# privilege drop in the entrypoint. The patchdeck user is created here; the entrypoint adjusts
# UID/GID at runtime.
# No OpenSSL in the runtime image (v2.13.6): Patchdeck's TLS and HTTPS are Go's own crypto, and the
# only users of libssl3/libcrypto3 were apk itself and busybox's ssl_client. Removing them (and apk)
# drops a whole class of CVEs that never touched Patchdeck but kept failing the scanners (11
# OpenSSL CVEs on 2026-11-28, 4 with no fix yet). Extra CAs: mount them and set SSL_CERT_DIR.
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates-bundle su-exec \
    && addgroup -g 1000 patchdeck \
    && adduser -D -H -u 1000 -G patchdeck patchdeck \
    && mkdir -p /data && chown patchdeck:patchdeck /data \
    && apk del --no-cache --purge ssl_client apk-tools libssl3 libcrypto3 \
    && test -s /etc/ssl/certs/ca-certificates.crt

COPY --from=api-build /out/patchdeck /app/patchdeck
# ZIP downloads do not reliably preserve executable permissions. Also tolerate
# Windows line endings when the build context was extracted on Windows.
COPY --chmod=755 entrypoint.sh /app/entrypoint.sh
RUN sed -i 's/\r$//' /app/entrypoint.sh

EXPOSE 6070

# Baked-in healthcheck: the binary probes its own /healthz over loopback in whichever mode it
# serves (plain HTTP, or the self-signed HTTPS default), so no curl/wget is needed in the image and
# a generic probe can't false-fail on the cert. start-interval polls quickly while booting so a
# health-aware proxy (Traefik skips non-healthy containers) routes it within seconds of a restart.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=30s --start-interval=2s \
  CMD ["/app/patchdeck", "healthcheck"]

ENTRYPOINT ["/app/entrypoint.sh"]
