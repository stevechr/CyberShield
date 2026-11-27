#!/usr/bin/env sh
set -eu
FILE="${1:?Usage: scripts/restore.sh path/to/backup.dump}"
test -f "$FILE"
echo "WARNING: this overwrites database objects in the configured shield database."
docker compose exec -T db pg_restore -U shield -d shield --clean --if-exists < "$FILE"
