# Synology has slightly older Docker versions sometimes, but standard BuildKit is usually fine.
# Use a multi-stage build to keep the image small.

# Stage 1: Build
FROM golang:1.27.5-alpine AS builder

WORKDIR /app

# Copy dependency files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY *.go ./

# Build (go.mod/go.sum are authoritative; no `go mod tidy` at build time)
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o plex-oidc-bridge .

# Stage 2: Runtime
FROM alpine:3.25.1

# Pick up Alpine security fixes released after the base image was built,
# and add su-exec so the entrypoint can drop root privileges.
RUN apk upgrade --no-cache && apk add --no-cache su-exec

WORKDIR /app

# Copy the binary from the builder stage
COPY --from=builder /app/plex-oidc-bridge .
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh && mkdir -p /app/config

# Expose the port the app runs on
EXPOSE 8080

# Environment variables that can be overridden
ENV PORT=8080
ENV PUBLIC_URL=""
ENV OIDC_CLIENT_ID=""
# User/group the bridge runs as after the entrypoint fixes /app/config ownership
ENV PUID=1000
ENV PGID=1000

# Volume for persistence
VOLUME ["/app/config"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT}/.well-known/openid-configuration" || exit 1

# The container starts as root only so the entrypoint can chown /app/config
# (existing installs have root-owned files there); it then drops to PUID:PGID
# with su-exec before starting the bridge. The bridge itself never runs as root.
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint
ENTRYPOINT ["docker-entrypoint.sh"]
# nosemgrep: dockerfile.security.missing-user.missing-user
CMD ["./plex-oidc-bridge"]
