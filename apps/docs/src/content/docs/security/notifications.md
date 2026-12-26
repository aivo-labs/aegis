---
title: Real-Time Pluggable Notifications (Slack, Discord, Teams, Email, SMS, Webhook)
description: Zero-dependency Go alerting engine in apps/backend swappable via simple environment configuration.
---

**Aegis v1.5** ships a **pluggable real-time alerting engine** inside `apps/backend/internal/notify` built purely on the Go standard library (zero external dependencies). Channels can be switched or combined via environment variables without recompiling.

## Supported Channels

Set `AEGIS_NOTIFY_PROVIDERS` to any comma-separated list:
- **`slack`**: Incoming Webhook formatted with Slack Block Kit (`AEGIS_NOTIFY_SLACK_WEBHOOK_URL`)
- **`discord`**: Webhook with severity-colored Embeds (`AEGIS_NOTIFY_DISCORD_WEBHOOK_URL`)
- **`teams`**: Microsoft Teams MessageCard Webhook (`AEGIS_NOTIFY_TEAMS_WEBHOOK_URL`)
- **`email`**: Native SMTP + STARTTLS (`AEGIS_NOTIFY_SMTP_HOST`, `PORT`, `USER`, `PASSWORD`, `FROM`, `TO`)
- **`sms`**: Multi-provider HTTP SMS adapter (`AEGIS_NOTIFY_SMS_PROVIDER=twilio|freemobile|generic`)
- **`webhook`**: Generic JSON payload signed with `X-Aegis-Signature: sha256=<hmac-hex>` (`AEGIS_NOTIFY_WEBHOOK_URL`, `AEGIS_NOTIFY_WEBHOOK_SECRET`)

## Anti-Storm Protection & Severity Filtering

```bash
AEGIS_NOTIFY_PROVIDERS=slack,email,webhook
AEGIS_NOTIFY_MIN_SEVERITY=HIGH      # CRITICAL | HIGH | MEDIUM | INFO
AEGIS_NOTIFY_COOLDOWN_SEC=60        # Deduplicates identical alerts within 60s
```

## Verification Endpoints

- `GET /api/v1/notifications/status` — Lists active providers, severity threshold, and cooldown without exposing secrets.
- `POST /api/v1/notifications/test` (requires `X-Aegis-Internal-Token` when configured) — Sends a synchronous test alert to every configured channel and returns per-channel delivery results.
