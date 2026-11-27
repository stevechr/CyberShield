# Acceptance Matrix

| Acceptance item from master prompt | Package status |
|---|---|
| Customer registration and login | Implemented with email verification |
| Organization creation | Implemented during registration |
| MFA | Implemented as optional TOTP |
| Tenant isolation | Organization-scoped queries; PostgreSQL RLS still outstanding |
| Asset verification | DNS TXT ownership proof |
| Purchase service | PayHere checkout implemented; provider configuration and sandbox test outstanding |
| Verified payment activates entitlement | Implemented in signed webhook; sandbox test outstanding |
| Authorized scan scheduling | Web and TCP service inventory profiles; authorization rechecked in worker |
| Real background workers | Celery worker and Beat configured; runtime not tested here |
| Findings with evidence | Implemented for web baseline findings |
| Downloadable reports | PDF and JSON endpoints |
| Scheduled monitoring | Celery Beat + monitoring worker |
| Alerts | In-app notifications and availability incidents |
| Admin management | Admin allowlist, customers, leads, jobs, plans, tickets |
| Compliance | Selected starter controls for NIST CSF 2.0, ISO/IEC 27001:2022 and CIS Controls v8; self-assessment only, not complete normative catalogues or certification |
| Local agent enrollment | One-time enrollment and token-authenticated heartbeat |
| Failed job recovery | Basic worker failure state; full dead-letter/retry operations outstanding |
| Audit logs | Important registration, asset, scan, team and billing events |
| Backup restore | Documented procedure; not executed |
| Critical security tests | Unit tests only; full penetration test outstanding |
| Reproducible deployment | Compose files and docs; container startup not executed here |
| No mock scan data | No fabricated scan results; unavailable integrations return unavailable/not configured |

| Zero-touch notification delivery | Implemented asynchronous SMTP dispatcher with bounded retries; preferences and per-recipient delivery ledger outstanding |
| Scan worker separation | Dedicated Nmap scan queue/container with restrictive container settings; production egress firewall and ephemeral sandbox outstanding |
| Finding lifecycle | Open finding deduplication, first/last seen, occurrence count and cautious auto-resolution implemented |
| Request observability | Request IDs, access timing/status events and readiness checks for DB/Redis; centralized telemetry and distributed tracing outstanding |
