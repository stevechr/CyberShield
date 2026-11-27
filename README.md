# Cybersoft Shield Solutions — Enterprise Suite 3.0.0 Zero-Touch Hardening Build

**Product:** Integrated cybersecurity SaaS + security operations workspace  
**Build:** 3.0.0-zero-touch  
**Reference specification:** User's Cybersoft Shield Master Build Prompt  
**Baseline named in the specification:** NEXUS / Zero-Touch v0.18.0

> This is a substantial standalone implementation built from the master specification and the previous 1.0.0 foundation. The original NEXUS v0.18.0 archive was located in the Project Library but its raw bytes could not be materialized in this session. This release therefore does not claim a source-level NEXUS merge or verified backward compatibility. See `BUILD_STATUS.md`.

## Product surfaces

- Corporate website and service pages.
- Customer portal and security workspace.
- Organization and team management.
- Email verification and optional TOTP MFA.
- DNS TXT asset ownership verification and time-limited authorization grants.
- Safe web baseline assessment and opt-in Nmap TCP service inventory.
- Scheduled website/TLS/DNS monitoring.
- Passive certificate-transparency discovery.
- Uploaded-file ClamAV scanning (optional Compose profile).
- Opt-in local agent enrollment and file-hash telemetry.
- CISA KEV synchronization and search.
- Optional OpenAI/Ollama evidence analysis.
- SOC incidents, incident timelines and support tickets.
- Compliance self-assessment records.
- On-demand PDF and JSON scan reports.
- PayHere checkout and signed callback verification.
- Platform admin metrics, customers, leads, plans and jobs.
- PostgreSQL, password-protected Redis, Celery queues, dedicated restricted scan worker and Celery Beat.
- Durable asynchronous SMTP delivery for security notifications.
- Finding lifecycle deduplication, recurrence tracking and cautious auto-resolution.
- Docker Compose and GitHub Actions test workflow.

## Quick start (development)

Requirements: Docker Engine/Desktop with Compose v2.

1. Copy `.env.example` to `.env`.
2. Generate three independent URI-safe secrets with `openssl rand -hex 32` and set `JWT_SECRET`, `POSTGRES_PASSWORD` and `REDIS_PASSWORD`. Use the same `POSTGRES_PASSWORD` in `DATABASE_URL`; Compose builds the authenticated Redis URL from `REDIS_PASSWORD`.
3. Set `PLATFORM_ADMIN_EMAILS` to the email address you will use for the platform-owner account.
4. Set `PUBLIC_BASE_URL=http://localhost:3000`, `FRONTEND_ORIGIN=http://localhost:3000` and `ALLOWED_HOSTS=localhost,127.0.0.1`.
5. Start the platform:

   ```bash
   docker compose up --build
   ```

6. Open `http://localhost:3000`.
7. Register using the email configured as platform admin. In development, if SMTP is not configured, the registration response displays a one-time verification token. Open:

   `http://localhost:3000/verify-email.html?token=PASTE_TOKEN`

8. Sign in at `/portal.html`, register a domain, publish the displayed DNS TXT record, and verify ownership.
9. Open `/workspace.html` for monitoring, SOC, billing, malware, AI, threat intelligence, compliance, agents and reports.

### Optional malware scanning

ClamAV uses a substantial signature database and memory. Enable the official ClamAV service only when the host has sufficient resources (allow approximately 4 GB RAM for the ClamAV service):

```bash
docker compose --profile malware up --build
```

The ClamAV service is internal-only; do not publish port 3310 to the public internet. The official image uses TCP 3310 for `clamd`. The application scans only the uploaded file and does not claim a complete hosting-account scan.

### Local tests

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
pytest -q
```

The GitHub Actions workflow runs backend tests and Python syntax validation.

## Production configuration

Before public deployment:

- Set `APP_ENV=production`.
- Set a unique `JWT_SECRET` of at least 32 characters.
- Set `COOKIE_SECURE=true`.
- Set `FRONTEND_ORIGIN=https://your-domain`.
- Set `PUBLIC_BASE_URL=https://your-domain`.
- Use a strong database password and a managed secrets store.
- Generate `MFA_ENCRYPTION_KEY` using:

  ```bash
  python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  ```

- Configure SMTP credentials for email verification.
- Configure PayHere Merchant ID and domain-specific Merchant Secret.
- Set PayHere live/sandbox mode only after provider onboarding.
- Set `PLATFORM_ADMIN_EMAILS` to the real founder/admin account.
- Terminate TLS at a trusted reverse proxy or managed edge.
- Set `ALLOWED_HOSTS` to exact public hostnames (no wildcard). The active Nmap scan worker is a separate queue/container with a read-only filesystem, dropped Linux capabilities, no-new-privileges and concurrency 1. Restrict its network egress at the host/cloud network layer before production.
- Configure encrypted backups, monitoring, alerting and restore tests.
- Run an independent penetration test before accepting production customer data.

## PayHere setup

The billing adapter creates a hosted checkout form and verifies the provider's server callback signature before activating a subscription. Configure:

- `PAYHERE_MERCHANT_ID`
- `PAYHERE_MERCHANT_SECRET`
- `PAYHERE_SANDBOX`
- `PUBLIC_BASE_URL`

Register the exact production domain in PayHere's merchant integration settings and set the public notification URL to:

`https://your-domain/api/billing/webhooks/payhere`

PayHere Recurring API is used for monthly card authorization with `recurrence=1 Month` and `duration=Forever`. PayHere charges the authorized card on the provider's schedule. Signed server callbacks are verified before payment records, invoices and entitlements are updated. The platform does not activate a subscription based on a browser return page. See the official [Recurring API](https://support.payhere.lk/api-&-mobile-sdk/recurring-api) and [Subscription Manager API](https://support.payhere.lk/api-&-mobile-sdk/subscription-manager-api) documentation.

In-app cancellation and retry are wired through PayHere's Subscription Manager API. Configure `PAYHERE_APP_ID` and `PAYHERE_APP_SECRET` from a PayHere API key with the Automated Charging API permission. The merchant domain must be whitelisted by PayHere. Provider sandbox and live tests have not been executed in this environment. Refunds, accounting reconciliation and tax invoice compliance remain outstanding.

## Platform admin

Set `PLATFORM_ADMIN_EMAILS` before registering the administrator account. Admin routes are protected by a server-side email allowlist. Use `/admin.html` after verification and login.

## Important scope and safety boundaries

- Active assessment requires domain ownership proof and a current authorization grant.
- Network service inventory requires a separate explicit authorization step.
- Nmap uses TCP connect scanning, a limited top-100 port set, slow timing and no NSE scripts or exploit payloads.
- Certificate-transparency discovery is passive. Discovered hostnames are not automatically scanned.
- AI is optional, read-only and evidence-grounded; it cannot execute remediation.
- ClamAV upload scanning only inspects the submitted file.
- The local agent sends selected file metadata and hashes only. It does not upload file contents or accept remote shell commands.
- Compliance pages record customer self-assessments; they do not certify compliance.
- Open ports, failed checks and AI hypotheses are not automatically treated as confirmed vulnerabilities or compromise.

## Documentation

- `docs/DEEP_PRODUCT_AUDIT.md` — source audit, implemented fixes, gaps, zero-touch flow and production release gates.
- `BUILD_STATUS.md` — implemented, partial, unconfigured and unverified capabilities.
- `docs/DEEP_PRODUCT_AUDIT.md` — source audit, completed fixes, zero-touch flow and release gates.
- `docs/ARCHITECTURE.md` — component map and data flows.
- `docs/API_REFERENCE.md` — API routes and security requirements.
- `docs/SECURITY_MODEL.md` — trust boundaries and controls.
- `docs/INTEGRATIONS.md` — provider configuration and status.
- `docs/OPERATIONS.md` — deployment, backup, recovery and incident operations.
- `docs/ACCEPTANCE_MATRIX.md` — test evidence and outstanding acceptance criteria.
- `docs/ROADMAP.md` — remaining product phases.
- `agent/README.md` — local agent installation and limitations.
