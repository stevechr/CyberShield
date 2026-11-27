# Architecture Overview

```mermaid
flowchart LR
  B[Customer Browser] --> N[Nginx Static Site + Reverse Proxy]
  N --> A[FastAPI Control Plane]
  A --> P[(PostgreSQL)]
  A --> R[(Redis Broker)]
  R --> W[General Celery Workers]
  R --> SW[Dedicated Nmap Scan Worker]
  R --> C[Celery Beat]
  C --> R
  W --> P
  W --> D[Public DNS / Authorized Host]
  SW --> D
  W --> CT[crt.sh Certificate Transparency]
  W --> K[CISA KEV JSON]
  A --> PH[PayHere Checkout / Manager API]
  PH --> A
  A --> CL[ClamAV Internal Service]
  AG[Opt-in Local Agent] --> A
  AI[OpenAI / Ollama Optional] <--> A
```

## Components

- **Nginx:** serves the public site, proxies API requests, limits login/registration/lead request rates and sets browser security headers.
- **FastAPI:** identity, tenant access, ownership proof, billing, support, SOC, reports, compliance, admin and orchestration.
- **PostgreSQL:** tenant records, assets, grants, scans, findings, billing, incidents and audit data.
- **Redis:** Celery broker/result backend.
- **General Celery worker:** scheduled monitoring, passive CT discovery, CISA feed sync and notification delivery.
- **Dedicated scan worker:** bounded Nmap TCP service inventory and active assessment queue; separate image with Nmap, read-only filesystem, dropped capabilities, no-new-privileges and concurrency 1. Host/cloud egress policy and ephemeral sandbox are still required for production.
- **Celery Beat:** five-minute monitoring dispatcher, six-hour CISA KEV sync and one-minute notification email dispatcher.
- **ClamAV:** optional internal service for uploaded-file scans.
- **Local agent:** opt-in heartbeat and customer-selected file hash inventory.
- **PayHere:** recurring checkout and signed payment callbacks; Subscription Manager API for cancellation/retry.
- **AI provider:** optional evidence-only analysis; no tool execution.

## Assessment flow

1. Customer creates an organization and verifies their email.
2. Customer registers a hostname.
3. Customer publishes the DNS TXT challenge.
4. API validates DNS ownership and issues a time-limited grant.
5. Network service inventory requires an additional confirmation.
6. API checks the current subscription entitlement and queues a job.
7. Worker checks asset status, grant expiry, profile scope and entitlement again.
8. Worker executes a bounded check and records evidence/findings.
9. Customer reviews findings and downloads a PDF/JSON report.

## Billing flow

1. Customer owner/admin chooses a plan.
2. API creates a pending subscription and payment order.
3. Browser submits a server-generated, signed recurring checkout form to PayHere.
4. PayHere authorizes the card and posts signed notifications to the public callback.
5. API verifies merchant ID, signature, order, amount, currency, recurrence and duration.
6. Payment, invoice, subscription period and entitlements are updated.
7. Subsequent recurring installments are stored as separate payment and invoice records.
8. Cancellation/retry requests are sent through PayHere Subscription Manager API.

## Tenant boundary

Customer endpoints derive an organization from authenticated membership and filter all records by `org_id`. Worker tasks carry an `org_id` and asset ID. PostgreSQL RLS and tenant-specific encryption remain production hardening requirements.
