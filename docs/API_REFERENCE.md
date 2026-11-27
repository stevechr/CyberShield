# API Reference

All endpoints are prefixed with `/api`. The interactive OpenAPI page is enabled only outside production at `/api/docs`.

## Identity
- `POST /auth/register`
- `POST /auth/login`
- `POST /auth/logout`
- `GET /auth/me`
- `GET /auth/verify-email?token=...`
- `POST /auth/resend-verification`
- `POST /auth/mfa/setup`
- `POST /auth/mfa/enable`
- `POST /auth/mfa/disable`
- `POST /auth/mfa/verify`

## Assets and assessment
- `GET /assets`
- `POST /assets`
- `POST /assets/{asset_id}/verify`
- `POST /assets/{asset_id}/authorize-network`
- `POST /assets/{asset_id}/scans`
- `GET /scans`
- `GET /findings`
- `GET /dashboard`
- `GET /reports/scan/{scan_id}.pdf`
- `GET /reports/scan/{scan_id}.json`

## Monitoring and attack surface
- `GET /monitoring/config`
- `PUT /monitoring/config/{asset_id}`
- `POST /monitoring/run/{asset_id}`
- `GET /monitoring/history/{asset_id}`
- `POST /easm/{asset_id}/discover`
- `GET /easm/discovered`

## Threat intelligence and AI
- `GET /threat-intel/status`
- `GET /threat-intel/kev`
- `POST /threat-intel/kev/sync` (platform administrator)
- `GET /ai/status`
- `POST /ai/analyze`

## Malware and agents
- `POST /malware/scan`
- `GET /malware/history`
- `POST /agents/enrollments`
- `POST /agents/enroll`
- `POST /agents/heartbeat` (agent bearer token)
- `GET /agents`
- `POST /agents/{agent_id}/revoke`

## SOC, support and compliance
- `GET /soc/incidents`
- `POST /soc/incidents`
- `GET /soc/incidents/{incident_id}`
- `PATCH /soc/incidents/{incident_id}`
- `POST /soc/incidents/{incident_id}/events`
- `GET /support/tickets`
- `POST /support/tickets`
- `GET /support/tickets/{ticket_id}`
- `POST /support/tickets/{ticket_id}/messages`
- `GET /support/notifications`
- `POST /support/notifications/{notification_id}/read`
- `GET /compliance/frameworks`
- `GET /compliance/assessments`
- `PUT /compliance/assessments/{framework_key}/{control_id}`

## Billing
- `GET /billing/plans`
- `GET /billing/subscription`
- `POST /billing/checkout`
- `POST /billing/subscription/{subscription_id}/cancel`
- `POST /billing/subscription/{subscription_id}/retry`
- `GET /billing/payments`
- `GET /billing/invoices`
- `POST /billing/webhooks/payhere`

## Team and platform administration
- `GET /team/members`
- `PATCH /team/members/{user_id}`
- `GET /system/integrations`
- `GET /admin/overview`
- `GET /admin/analytics`
- `GET /admin/customers`
- `GET /admin/leads`
- `PATCH /admin/leads/{lead_id}`
- `GET /admin/jobs`
- `GET /admin/tickets`
- `GET /admin/tickets/{ticket_id}`
- `POST /admin/tickets/{ticket_id}/messages`
- `PATCH /admin/tickets/{ticket_id}`
- `GET /admin/plans`
- `PUT /admin/plans/{slug}`

## Request security

- Cookie-authenticated state-changing requests require the `X-CSRF-Token` header matching `cs_csrf`.
- Agent heartbeat uses an agent bearer token.
- PayHere webhook uses the provider signature, not browser cookies.
- Public lead capture and registration/login have edge rate limits in Nginx.
- Platform admin endpoints require the configured email allowlist; production also requires MFA.
