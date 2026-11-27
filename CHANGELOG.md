# Changelog

## 3.0.0-zero-touch — Zero-Touch Hardening Build
- Fixed scanner TLS exception-path and HTTP request framing defects.
- Fixed monitoring alert deduplication timestamp defect.
- Added request correlation IDs, host validation, request-size guard, API no-store headers and production HSTS.
- Added Redis password authentication and dependency-aware readiness.
- Restricted integration status to platform administrators.
- Added server-side RBAC for asset registration, ownership verification, network authorization, scanning and agent enrollment/revocation.
- Added explicit organization selection for multi-organization users.
- Separated Nmap into a dedicated, restricted, low-concurrency scan worker and queue.
- Added bounded Celery retries, worker-loss recovery and queue routing.
- Added asynchronous notification email delivery with retries and verified owner/admin recipients.
- Added finding lifecycle tracking, deduplication, recurrence counts and cautious auto-resolution.
- Added database migrations 0003 and 0004 and regression tests.
- Added a deep product audit and staged production acceptance gates.

## 2.0.0-suite
- Expanded the foundation into a multi-module customer and platform workspace.
- Added email verification and optional TOTP MFA.
- Added tenant-aware billing, PayHere recurring callbacks and subscription manager cancellation/retry.
- Added safe web and Nmap TCP inventory profiles, scheduled monitoring, passive CT discovery and CISA KEV ingestion.
- Added ClamAV upload scanning, opt-in local agent, SOC, support, compliance and PDF/JSON reports.
- Added corporate website, customer workspace, admin console, Docker Compose, CI and operational docs.
