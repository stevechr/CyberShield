# Roadmap

## 2.0 suite foundation
Corporate website, customer portal, tenant model, email verification, optional MFA, DNS ownership, safe web and Nmap inventory profiles, monitoring, passive CT discovery, ClamAV upload scan, agent enrollment, CISA KEV, optional AI, SOC incidents, support, compliance self-assessment, reports, PayHere checkout and platform admin.

## Phase 2 — Commercial operations
Refunds, payment reconciliation, tax-compliant invoice exports, SMTP event delivery, notification preferences, customer invitations, full CRM, quotation/proposal flow, usage metering and plan quotas.

## Phase 3 — Security assessment
OWASP ZAP baseline, curated Nuclei templates, authenticated web testing, API security testing, NVD/EPSS enrichment, CVE-to-service correlation, retesting and professional VAPT workflows.

## Phase 4 — Malware and EASM
YARA rules management, remote hosting integration, authorized SSH agent, webshell heuristics, file-change baselines, cloud inventory, certificate transparency history and controlled validation of discovered assets.

## Phase 5 — AI and SOC
RAG with tenant isolation, evidence retrieval, model evaluation, prompt-injection red-team tests, MITRE ATT&CK mapping, alert correlation, escalation policies and human-approved playbooks.

## Phase 6 — Agent and cloud
Signed Windows/Linux agent installers, signed updates and rollback, macOS agent, cloud posture connectors, Kubernetes assessment and internal network inventory.

## Phase 7 — Enterprise readiness
PostgreSQL RLS, SSO/SAML/OIDC, SCIM, fine-grained RBAC, immutable audit export, object storage, retention controls, multi-region recovery, load testing, independent penetration test and compliance audit preparation.


## 3.0.0 delivery notes

Completed in this hardening increment: scanner/monitoring regression fixes, server-side role enforcement, explicit organization selection at API boundary, Redis authentication, request correlation and size guards, dedicated Nmap queue/container, bounded Celery retries, notification email dispatch and finding lifecycle tracking.

## Production roadmap (ordered)

### P0 — Security boundaries
- PostgreSQL RLS and tenant-isolation tests.
- Worker egress firewall and ephemeral per-job sandbox.
- Session revocation and password/account recovery.
- Full RBAC matrix across every customer and admin route.
- Secret vault and rotation procedures.

### P1 — Zero-touch reliability
- Transactional outbox for task publication and notifications.
- Stuck-job reconciler, dead-letter queue and idempotent consumers.
- Notification preferences and per-recipient delivery ledger.
- Backup automation, encrypted offsite copies and restore drills.
- Metrics, tracing, SLOs and operational alerting.

### P1 — Monitoring product depth
- Uptime SLO history, maintenance windows and escalation.
- SPF/DKIM/DMARC/DNSSEC checks and DNS change history.
- Page integrity snapshots, script/resource diffs and redirect analysis.
- Report scheduling and retest workflow.

### P2 — Assessment and intelligence
- Isolated OWASP ZAP/Nuclei and authenticated application workflows.
- API security assessment and cloud posture integrations.
- YARA management, remote file integrity collection and server-side malware triage.
- NVD, EPSS, MITRE ATT&CK and IOC enrichment adapters.

### P2/P3 — Commercial maturity
- PayHere reconciliation, refunds, tax invoice workflow and annual billing.
- Quotes, proposals, customer invitation and renewal CRM.
- SSO/SAML/OIDC, SCIM, object storage and audit exports.
- Cost metering, asset quotas, scan quotas and autoscaling.
