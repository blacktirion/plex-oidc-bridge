#!/bin/sh
set -eu

# Started as root: make sure the config volume (which may hold root-owned
# files from older versions) belongs to PUID:PGID, then drop privileges.
if [ "$(id -u)" = "0" ]; then
  PUID="${PUID:-1000}"
  PGID="${PGID:-1000}"
  case "$PUID$PGID" in
    *[!0-9]*|'') echo "PUID and PGID must be numeric" >&2; exit 1 ;;
  esac
  if [ "$PUID" = "0" ]; then
    echo "WARNING: PUID=0, the bridge will run as root" >&2
  fi
  mkdir -p /app/config
  chown -R "$PUID:$PGID" /app/config
  exec su-exec "$PUID:$PGID" "$@"
fi

# Already started as a non-root user (e.g. `user:` in compose): run as-is.
exec "$@"
