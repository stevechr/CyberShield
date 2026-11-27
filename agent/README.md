# Cybersoft Shield Local Agent 2.0

The agent is opt-in and does not implement stealth, arbitrary remote command execution, credential collection or privilege escalation.

## Enroll
1. In the customer portal, create an agent enrollment code.
2. On the authorized endpoint, run:
   ```bash
   python agent.py enroll --api-base https://YOUR-SHIELD-DOMAIN/api --code ONE_TIME_CODE
   ```
3. Keep `~/.cybersoft-shield/agent.json` private (permissions 0600 where supported).

## Send a heartbeat and file hashes
```bash
python agent.py heartbeat --watch-dir /etc --watch-dir /opt/your-app
```

The agent sends hostname/platform metadata and SHA-256 hashes for at most 1,000 files / 32 MB total. It does not upload file contents. The agent is a basic enrollment and integrity telemetry client, not a full EDR, antivirus, process monitor or signed auto-updater. Run with only the filesystem permissions required for the directories explicitly selected by the customer.
