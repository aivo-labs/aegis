# ADR-0002 : Traefik ForwardAuth PEP Ingress & WAF In-Memory Zero-Latency

* **Statut** : **Accepté**
* **Date** : 2026-11-09
* **Décideurs** : Équipe Architecture Aegis & Aivo Labs
* **Périmètre** : `apps/gate-proxy`, Ingress Traefik, Traefik ForwardAuth Middleware

---

## 1. Contexte & Problématique

Traefik est le reverse-proxy d'entrée principal sur le VPS de production, assurant le routage des noms de domaine, la gestion des certificats Let's Encrypt et la communication avec Dokploy.

Pour protéger les applications souveraines et les sites hébergés (`aivo.fr`, `aegis.aivo.fr`, `nicolas.baud.dev`, etc.) contre les attaques web automatisées (scanners Nikto/Nuclei, bots CMS, injections SQL, RCE, traversal path, SSRF), nous avions besoin d'un **moteur WAF d'inspection Zero-Trust (PEP — Policy Enforcement Point)** qui respecte les contraintes suivantes :
1. **Ultra-faible latence** : Moins d'une milliseconde d'impact sur le temps de traitement des requêtes HTTP.
2. **Autonomie & Frugalité** : Aucun recours à des services cloud tiers payants ou des agents lourds (ex: Cloudflare WAF, ModSecurity C++ lourd ou AWS WAF).
3. **Protection contre le déni de service administratif** : Le WAF ne doit sous aucun prétexte bloquer l'accès au tableau de bord Dokploy ou verrouiller l'adresse IP de l'administrateur en cas d'alerte.

---

## 2. Décision Architecturale

Nous mettons en œuvre le patron **Traefik ForwardAuth** couplé à un moteur WAF in-memory hautement optimisé dans [`apps/gate-proxy`](../../apps/gate-proxy).

### 2.1 Mécanisme d'Inspection Ingress Traefik

```mermaid
sequenceDiagram
    autonumber
    actor Client as 🌐 Client Web
    participant Traefik as 🛡️ Traefik Ingress (Port 443)
    participant Gate as ⚙️ Aegis Gate PEP (:8000)
    participant Backend as 📦 Application Protégée

    Client->>Traefik: Requête HTTPS entrante
    Traefik->>Gate: GET /_aegis/verify (En-têtes, URI, IP)
    Note over Gate: Inspection In-Memory (< 0.5 ms)<br/>1. IP Ban check<br/>2. Canonicalisation<br/>3. Shannon Entropy<br/>4. Règles WAF / Regex
    alt Menace Détectée (ou IP Bannie)
        Gate-->>Traefik: HTTP 403 Forbidden + Diagnostic JSON
        Traefik-->>Client: 403 Bloqué par Aegis Zero-Trust PEP
    else Trafic Légitime
        Gate-->>Traefik: HTTP 200 OK + En-têtes injectés
        Traefik->>Backend: Acheminement de la requête
        Backend-->>Client: Réponse applicative
    end
```

### 2.2 Pipeline d'Évaluation In-Memory (Go Natif + Coraza WAF v3 OWASP CRS v4 — Phase P2 / Verrou n°6B)

Depuis la Phase P2 (`apps/gate-proxy` porté en **Go 1.25 natif**), l'inspection WAF combine un **durcissement protocolaire Pre-WAF**, la **couche propriétaire Anti-Artex** et le moteur industriel **Coraza WAF v3 embarquant OWASP Core Rule Set v4** en mémoire :

1. **Pure BFF & Bypass Contrôle** : `/api/auth/*` (OIDC PKCE + cookies AES-256-GCM avec Context-Binding), `/health` et exemptions M2M (`X-Aegis-Internal: PEP-Ingress`).
2. **Exemption Assets Statiques** : `/_astro/*`, `/favicon.svg` et extensions statiques hors `/api/` et `/_aegis/`.
3. **Règle 0 — Durcissement Protocolaire Pre-WAF** :
   * Plafond volumétrique **`HTTP 413`** (`> 32 Ko`, évalué *avant* la blacklist IP et Coraza).
   * Plafond d'en-têtes **`HTTP 431`** (`> 64` en-têtes, `> 4 Ko` unitaire, `> 8 Ko` cumulé), protection **Anti-Compression Bomb** et conformité **Multipart RFC 2046** (blocage des uploads exécutables déguisés `.jpg.php`).
4. **Quarantaine IP, Rate-Limiting & Anti-BOLA** :
   * Blacklist IP (`Auto-Jail` 15 min après 3 infractions critiques en 5 min), limiteur à fenêtre glissante (`60 req / 10 s -> HTTP 429`), et détection d'énumération séquentielle **BOLA/IDOR**.
5. **Couche Propriétaire Aegis Anti-Artex** :
   * **Canary Honeypot & Tripwire** (`/.env.canary` + ban 60 min si secret leurre rejoué), callbacks **OAST** entrants (`interact.sh`, `oast.*`), verrouillage **API Schema / Swagger / GraphQL**, **Mass Assignment / Prototype Pollution**, **Virtual Patching Zero-Day** (PHP2Shell, JNDI) et détection de **scanners / agents pentest IA** (Nikto, SQLmap, ARTEX, Hexstrike).
6. **Moteur Coraza WAF v3 (OWASP Core Rule Set v4)** :
   * Évaluation complète URI + en-têtes + corps (`SecRequestBodyLimit 32768`, `AEGIS_WAF_PARANOIA_LEVEL=1..4`) couvrant SQLi (`942xxx`), XSS (`941xxx`), LFI (`930xxx`), RCE (`932xxx`/`933xxx`) et violations protocolaires (`920xxx`/`921xxx`).
7. **Réponse Durcie** : mode **Stealth Block** (`403` opaque sans fuite de règle) et **Adaptive Tarpit** borné à 50 connexions simultanées.

---

## 3. Conséquences

### 3.1 Avantages (Positifs)
* **Couverture industrielle OWASP CRS v4** : centaines de règles éprouvées en production compilées en mémoire dans un binaire Go statique, complétées par la défense comportementale Anti-Artex.
* **Zéro rupture de compatibilité** : fonctionne avec n'importe quelle application conteneurisée derrière Traefik (ForwardAuth `/_aegis/verify`) ou en Reverse-Proxy direct sans modifier le code source cible.
* **Traçabilité totale** : chaque décision alimente `security_audit_logs` avec l'ID de règle OWASP CRS racine et la latence mesurée.

### 3.2 Garde-fous & Bonnes Pratiques
* **Isolation du middleware Traefik** : Le middleware `aegis-auth-pep` ne doit **jamais** être appliqué sur le routeur Traefik interne de Dokploy (dashboard Dokploy), assurant que l'interface d'administration reste toujours opérationnelle même en cas d'anomalie sur le WAF.
