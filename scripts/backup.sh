#!/usr/bin/env sh
set -eu
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${1:-./backups}"
mkdir -p "$OUT"
docker compose exec -T db pg_dump -U shield -d shield -Fc > "$OUT/shield-$STAMP.dump"
echo "Created $OUT/shield-$STAMP.dump"
