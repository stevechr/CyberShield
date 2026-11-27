# Security Model

## Trust boundaries

- Browser: untrusted. No database credentials, provider secrets or scanner tokens are exposed to the frontend.
- API/control plane: identity, tenant authorization, ownership proof, billing state and orchestration.
- Worker plane: isolated background assessment and monitoring; must have restricted egress.
- ClamAV service: internal-only malware scanning endpoint.
- External data: DNS answers, HTTP headers, CT records, uploaded files and threat feeds are untrusted.
- Local agent: opt-in, one-time enrollment, bearer token, no remote command execution.

## Authorization

1. Customer registers a hostname.
2. Customer publishes a random TXT challenge at `_cybersoft-shield.<hostname>`.
3. Server resolves the TXT record and creates a time-limited grant.
4. API validates the grant and selected scan profile.
5. Worker revalidates asset, grant expiry and profile scope before execution.
6. Network service inventory requires an additional explicit customer confirmation.

DNS ownership proof does not replace written authorization for a third-party system.

## Scan controls

- Hostname-only input; IP literals and URL paths are rejected.
- A/AAAA resolution rejects non-global addresses.
- HTTP baseline connects to a previously validated public IP.
- HTTP scanner sends bounded `HEAD /` requests and does not follow redirects.
- Nmap uses TCP connect mode, top 100 ports, slow timing, version-light and no NSE scripts.
- No exploit payloads, brute force, denial-of-service or arbitrary remote shell.
- Passive CT discovery never triggers active scanning.
- Restrict worker egress at network/firewall level; application validation alone is not enough.

## Authentication

- scrypt password hashing.
- Short-lived JWT in HttpOnly cookie.
- Double-submit CSRF token and same-origin Origin validation for state-changing cookie-authenticated requests.
- Optional TOTP MFA with Fernet-encrypted secret.
- Email verification token hashes are stored, not plaintext tokens.
- Production requires HTTPS secure cookies and unique JWT secret.

## Tenant isolation

All customer APIs filter by organization membership. Before production, add PostgreSQL Row-Level Security, tenant context in worker jobs, cross-tenant integration tests, granular RBAC and tenant-specific encryption boundaries.

## File handling

- Uploaded malware evidence limited to 25 MB.
- File bytes are scanned in memory through ClamAV and are not persisted.
- Agent sends hashes and metadata for customer-selected directories only.
- Never claim that a file upload scan equals a complete server or website scan.

## AI safety

- AI receives tenant-scoped finding evidence only.
- Evidence is explicitly treated as untrusted content, not instructions.
- AI output is a hypothesis/recommendation, not a verified finding.
- No autonomous remediation or tool execution.
- Human review is required.

## Production checklist

- Independent penetration test.
- PostgreSQL RLS and tenant-isolation tests.
- MFA recovery codes, session revocation and login throttling.
- Dependency and container scanning in CI.
- Encrypted backups and restore drill.
- Centralized logs, metrics and traces with secret redaction.
- Rate limits and per-tenant scan quotas.
- Secrets manager and key rotation.
- Incident response and breach-notification procedure.
- Privacy/legal review and retention/deletion controls.


## 3.0.0 hardening controls

- Trusted Host validation rejects unknown Host headers; production must set exact `ALLOWED_HOSTS`.
- Request correlation IDs and bounded request-body checks are applied at the API boundary.
- API responses are `no-store`; HSTS is emitted when secure cookies are configured.
- Redis requires a password in Compose and readiness checks test both PostgreSQL and Redis.
- Sensitive tenant operations enforce organization roles server-side; multi-organization accounts must select the target organization explicitly.
- Active Nmap jobs use a separate queue and restricted container. This is defense-in-depth, not a substitute for a network egress firewall, syscall sandbox, ephemeral job environment or PostgreSQL RLS.
