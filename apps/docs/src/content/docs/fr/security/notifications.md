---
title: Notifications Temps Réel Pluggables (Slack, Discord, Teams, Email, SMS, Webhook)
description: Moteur d'alerting temps réel en Go stdlib pur dans apps/backend, interchangeable par simple configuration.
---

**Aegis v1.5** intègre un **moteur d'alerting temps réel pluggable** dans `apps/backend/internal/notify`, développé en **Go stdlib pur** (zéro dépendance externe). Vous pouvez changer de canal ou cumuler plusieurs canaux par simple variable d'environnement.

## Canaux Supportés

Définissez `AEGIS_NOTIFY_PROVIDERS` avec la liste des canaux souhaités séparés par des virgules :
- **`slack`** : Incoming Webhook au format Block Kit (`AEGIS_NOTIFY_SLACK_WEBHOOK_URL`)
- **`discord`** : Webhook avec Embeds colorés par sévérité (`AEGIS_NOTIFY_DISCORD_WEBHOOK_URL`)
- **`teams`** : Webhook Microsoft Teams MessageCard (`AEGIS_NOTIFY_TEAMS_WEBHOOK_URL`)
- **`email`** : SMTP / STARTTLS natif (`AEGIS_NOTIFY_SMTP_HOST`, `PORT`, `USER`, `PASSWORD`, `FROM`, `TO`)
- **`sms`** : Adaptateur SMS HTTP multi-opérateurs (`AEGIS_NOTIFY_SMS_PROVIDER=twilio|freemobile|generic`)
- **`webhook`** : Payload JSON générique signé `X-Aegis-Signature: sha256=<hmac-hex>` (`AEGIS_NOTIFY_WEBHOOK_URL`, `AEGIS_NOTIFY_WEBHOOK_SECRET`)

## Protection Anti-Tempête & Filtrage

```bash
AEGIS_NOTIFY_PROVIDERS=slack,email,webhook
AEGIS_NOTIFY_MIN_SEVERITY=HIGH      # CRITICAL | HIGH | MEDIUM | INFO
AEGIS_NOTIFY_COOLDOWN_SEC=60        # Déduplique les alertes identiques sur 60s
```

## Endpoints d'Exploitation & Test

- `GET /api/v1/notifications/status` — Retourne les canaux actifs, le seuil de sévérité et le cooldown sans exposer aucun secret.
- `POST /api/v1/notifications/test` (protégé par `X-Aegis-Internal-Token`) — Envoie une alerte de test synchrone vers chaque canal actif et retourne le statut individuel de livraison.
