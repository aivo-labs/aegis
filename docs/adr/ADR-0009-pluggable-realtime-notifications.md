# ADR-0009 : Moteur de Notifications Temps Réel Pluggable Multi-Canaux (Go Stdlib Pur)

* **Statut** : **Accepté**
* **Date** : 2026-12-26
* **Décideurs** : Équipe Architecture Aegis & Aivo Labs
* **Périmètre** : `apps/backend/internal/notify`, Alerting SecOps Temps Réel

---

## 1. Contexte & Problématique

Les équipes SecOps exploitant Aegis utilisent des canaux d'astreinte hétérogènes selon les organisations (Slack, Discord, Microsoft Teams, Email SMTP souverain, SMS d'astreinte, ou Webhook SIEM/n8n/PagerDuty). Le système d'alerting doit permettre de basculer ou de cumuler ces canaux **par simple configuration**, sans jamais introduire de dépendances externes lourdes dans `apps/backend` ni bloquer l'ingestion des logs en cas de panne d'un service tiers.

---

## 2. Décision Architecturale

Nous implémentons le package [`apps/backend/internal/notify`](../../apps/backend/internal/notify) en **Go stdlib pur** (`net/http`, `net/smtp`, `crypto/tls`, `crypto/hmac`) autour de :
1. **Pattern Strategy (`Notifier`)** : interface à deux méthodes (`Name()`, `Send(ctx, AlertEvent)`), implémentée nativement pour `slack`, `discord`, `teams`, `email`, `sms` (`twilio` / `freemobile` / `generic`) et `webhook` (signé `X-Aegis-Signature: sha256=...`).
2. **Factory déclarative (`AEGIS_NOTIFY_PROVIDERS`)** : instanciation dynamique des canaux à partir des variables d'environnement.
3. **Dispatcher asynchrone anti-tempête** : file bornée non bloquante (128 événements), filtre de sévérité (`AEGIS_NOTIFY_MIN_SEVERITY`), cooldown de déduplication (`AEGIS_NOTIFY_COOLDOWN_SEC`), retries exponentiels et endpoints `/api/v1/notifications/status` & `/api/v1/notifications/test`.

---

## 3. Conséquences

* **Zéro dépendance externe ajoutée** dans `apps/backend/go.mod`.
* **Changement de canal instantané** par simple édition `.env` / variable d'environnement Docker.
