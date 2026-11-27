# Integrations

## PayHere

Official references: [Recurring API](https://support.payhere.lk/api-&-mobile-sdk/recurring-api) · [Subscription Manager API](https://support.payhere.lk/api-&-mobile-sdk/subscription-manager-api) · [API Overview](https://support.payhere.lk/api-&-mobile-sdk)

- State: implemented; unconfigured until merchant credentials are supplied.
- Environment: `PAYHERE_MERCHANT_ID`, `PAYHERE_MERCHANT_SECRET`, `PAYHERE_SANDBOX`, `PUBLIC_BASE_URL`.
- Callback: `/api/billing/webhooks/payhere`.
- The server validates merchant ID, MD5 callback signature, order ID, amount and currency before marking a payment paid.
- Browser return/cancel pages never activate a subscription.
- Checkout submits `recurrence=1 Month` and `duration=Forever`, so PayHere automatically charges the card after the customer authorizes recurring billing.
- The callback handler records distinct recurring installments, invoices, next billing dates, failures and chargebacks.
- In-app cancel/retry uses the PayHere Subscription Manager API. Configure `PAYHERE_APP_ID` and `PAYHERE_APP_SECRET` from an API key with Automated Charging API permission and whitelist the live domain.
- PayHere merchant secrets are domain-specific; use the secret generated for the actual registered domain.
- The callback URL must be publicly reachable; localhost callbacks cannot be tested by PayHere.
- Sandbox/live recurring payments, cancel and retry have not been tested in this build environment.

### PayHere Subscription Manager API credentials

1. In PayHere, open Settings → API Keys.
2. Create an API key and allowlist the production domain.
3. Enable the **Automated Charging API** permission.
4. Copy the App ID and App Secret into `PAYHERE_APP_ID` and `PAYHERE_APP_SECRET`.
5. Use sandbox credentials and the sandbox domain while testing.
6. The API obtains short-lived OAuth access tokens and uses them only for cancel/retry requests.

## SMTP

- State: optional.
- Environment: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`.
- Used for email verification. Other notification delivery workflows remain outstanding.
- SMTP secrets are not returned to browser clients.

## ClamAV

Official reference: [ClamAV Docker installation](https://docs.clamav.net/manual/Installing/Docker.html).

- State: optional; Compose profile `malware`.
- Start with `docker compose --profile malware up --build`.
- Internal TCP endpoint: `clamav:3310`.
- Do not publish port 3310 to the internet; ClamAV TCP protocol is not encrypted.
- Upload scan limit: 25 MB.
- Only submitted file bytes are scanned and discarded after processing.
- ClamAV service memory can be significant; allow approximately 4 GB RAM.
- If ClamAV is unavailable, result is `not_scanned`, never `clean`.

## Nmap

- State: included in backend container image.
- Safe profile: TCP connect scan, version-light, top 100 ports, low timing, no NSE scripts.
- Separate customer confirmation is required before `safe_network_baseline`.
- Output is service inventory only; open ports are not automatically vulnerabilities.

## CISA KEV

Official feed: [CISA Known Exploited Vulnerabilities JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json).

- State: implemented.
- Source: official CISA JSON catalogue.
- Sync cadence: every six hours via Celery Beat.
- No API key is required for the public JSON feed.
- Records include CVE ID, vendor, product, title, date added, due date, ransomware flag and required action.
- Feed freshness is the last successful sync time; it is not real-time alerting.

## AI providers

- State: optional.
- `AI_PROVIDER=none|openai|ollama`.
- OpenAI: `OPENAI_API_KEY`, `OPENAI_MODEL`.
- Ollama: `OLLAMA_BASE_URL`, `OLLAMA_MODEL`.
- Analysis receives only tenant-owned finding evidence and returns AI-generated text labelled as non-verified.
- AI has no tool execution or remediation permission.
- Do not submit customer secrets unless the customer has approved the provider and data processing terms.

## Other threat feeds

VirusTotal, AbuseIPDB, URLScan, NVD, EPSS and MITRE ATT&CK are not active in this release. They must remain visibly unconfigured until API credentials, quotas, terms and data handling are implemented and tested.
