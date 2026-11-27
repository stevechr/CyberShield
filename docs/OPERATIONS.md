# Operations Runbook

## Start and stop

```bash
cp .env.example .env
# Edit secrets and provider settings
docker compose up --build -d
docker compose ps
docker compose logs -f api worker beat web
```

Optional ClamAV:
```bash
docker compose --profile malware up --build -d
docker compose logs -f clamav
```

Stop:
```bash
docker compose down
```

Persistent data volumes are `shield_pgdata`, `shield_redis` and optional `shield_clamav`.

## Health

- Liveness: `/health/live`
- Readiness: `/health/ready`
- API docs in non-production: `/api/docs`
- Integration readiness: authenticated `/api/system/integrations`

## Database backup

Run from the Docker host:
```bash
docker compose exec -T db pg_dump -U shield -d shield -Fc > shield-backup.dump
```

Restore into a separately prepared database:
```bash
cat shield-backup.dump | docker compose exec -T db pg_restore -U shield -d shield --clean --if-exists
```

A backup is not verified until a restore drill has succeeded. Encrypt backups, restrict access and store an off-host copy.

## Queue operations

- Worker: `celery -A app.worker.celery_app worker`
- Scheduler: `celery -A app.worker.celery_app beat`
- Failed scan jobs are visible to platform administrators.
- The current package does not include a dead-letter queue dashboard or automatic retry policy for every external task.

## Security incidents

1. Preserve the incident timeline and associated evidence.
2. Record analyst notes and assign an owner.
3. Do not perform destructive customer remediation automatically.
4. Obtain explicit customer approval for containment or production changes.
5. Record outcome and close only after verification.

## Production deployment checklist

- HTTPS reverse proxy and secure cookies.
- Unique secrets and secrets manager.
- Firewall and worker egress restrictions.
- Database access limited to application network.
- Redis not publicly exposed.
- ClamAV TCP not publicly exposed.
- Admin email allowlist verified.
- SMTP and PayHere callbacks tested.
- Database backup and restore tested.
- Monitoring and error reporting configured.
- Independent penetration test completed.
- Privacy/terms/SLA templates reviewed by legal counsel.
