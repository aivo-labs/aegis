# ADR-0003 : DNS Sinkhole Egress & Filtrage Anti-Exfiltration C2 (Port 5053)

* **Statut** : **Accepté**
* **Date** : 2026-11-09
* **Décideurs** : Équipe Architecture Aegis & Aivo Labs
* **Périmètre** : `apps/egress-gateway`, Sécurité Réseau Egress, Ollama Nimble IA

---

## 1. Contexte & Problématique

La sécurité périmétrique classique se focalise quasi-exclusivement sur les flux entrants (Ingress). Or, dans un environnement moderne hébergeant des conteneurs applicatifs et des workflows d'automatisation (ex: n8n, runners CI/CD, dépendances open-source compromises), les attaques les plus destructrices exploitent les **flux sortants (Egress)** :
* **Ransomwares & Reverse Shells** : Tentatives de connexion vers des serveurs Command & Control (C2) pour télécharger des charges utiles ou recevoir des ordres.
* **Exfiltration de données via DNS Tunneling** : Encodage de données sensibles dans des sous-domaines à forte entropie (ex: `data-exfil.xyz123abc456.evil.com`) contournant les pare-feux conventionnels.
* **Algorithmes de Génération de Domaines (DGA)** : Domaines éphémères générés dynamiquement par des botnets pour échapper aux listes noires statiques.

Inspecter l'ensemble du trafic HTTPS sortant par déchiffrement TLS (MITM) est lourd, complexe, énergivore et pose de sérieux problèmes de confidentialité (RGPD).

---

## 2. Décision Architecturale

Nous déployons une **Passerelle de Filtrage Egress DNS & Sinkhole** autonome ([`apps/egress-gateway`](../../apps/egress-gateway)) écoutant sur le port **5053 (UDP & TCP)**, raccordée au réseau interne des conteneurs.

```mermaid
flowchart LR
    Conteneur["📦 Conteneur Applicatif<br/>(ex: n8n, worker)"] -->|Requête DNS sortante| Egress["🛡️ Aegis Egress Gateway<br/>(Port 5053 UDP/TCP)"]
    
    subgraph Inspection Egress
        Egress -->|1. Analyse Entropie H_X| Shannon["🧮 Entropie Shannon DGA"]
        Shannon -->|Si suspicion| IA["🧠 Modèle IA Nimble Local<br/>(Ollama Sovereign)"]
    end

    IA -->|Verdict: C2 / DGA Malveillant| Sinkhole["🚫 SINKHOLE (0.0.0.0)<br/>+ Log egress_security_logs"]
    IA -->|Verdict: Légitime| Upstream["🌐 Résolveur DNS Amont<br/>(Quad9 / FDN Souverain)"]
    Upstream -->|Résolution IP| Conteneur
```

### 2.1 Pipeline d'Analyse et de Décision (Implémentation Go Natif — Phase P2 / Verrou n°6A)

Depuis la Phase P2 (`apps/egress-gateway` porté en **Go 1.25 natif** avec `github.com/miekg/dns`, empreinte `< 15 Mo RAM`), le pipeline exécute dans l'ordre :

1. **Neutralisation OAST & LOTC (`< 0.2 ms`)** : blocage immédiat des infrastructures de callbacks aveugles (`interact.sh`, `oast.*`, `burpcollaborator.net`, `canarytokens.com`) et des tunnels d'exfiltration cloud (`ngrok`, `trycloudflare.com`, `transfer.sh`).
2. **Match CTI CrowdSec / CERT-FR & Signatures Exfil (`< 0.3 ms`)** : blocage des domaines C2 connus et des patterns reverse-shell / DNS tunneling (`revshell`, `cobaltstrike`, `dnscat`, `iodine`).
3. **Calcul d'Entropie Shannon $H(X)$ & Évaluation IA Locale (Ollama Nimble)** :
   Les noms de domaine issus d'algorithmes DGA ou de tunneling présentent une dispersion statistique élevée ($H(X) \ge 3.55$). Le client System One interroge Ollama localement (timeout strict `350 ms`) avec fallback heuristique déterministe.
4. **Application du Sinkhole (`0.0.0.0` / `::`) ou Résolution Amont Réelle (`EGRESS_UPSTREAM_DNS`)** :
   - Si le domaine est malveillant (`BLOCK` / `QUARANTINE`), la passerelle renvoie `0.0.0.0` sans émettre aucune requête externe.
   - Si le domaine est légitime (`ALLOW`), `UDPUpstreamResolver` résout réellement le FQDN via les serveurs amont configurés (`1.1.1.1:53`, `9.9.9.9:53` par défaut) et enregistre les IP résolues dans le registre thread-safe **`DnsToIpAllowlist`** (TTL borné `[30s, 300s]`) pour bloquer les connexions TCP directes vers des IP littérales non résolues (`/api/v1/egress/verify-connection`).
5. **Audit Immuable** :
   Chaque interception sortante alimente la table `egress_security_logs` de façon asynchrone.

---

## 3. Conséquences

### 3.1 Avantages (Positifs)
* **Blocage proactif à la racine** : La menace est neutralisée au stade de la résolution DNS, rendant impossible l'établissement du canal de fuite de données.
* **Zéro déchiffrement TLS requis** : Respect total de la vie privée et de la confidentialité des échanges applicatifs légitimes.
* **Frugalité extrême** : Binaire statique Go sans runtime Node.js (`< 15 Mo RAM`), latence de filtrage sub-milliseconde.
* **Confinement DNS-to-IP effectif** : Les IP réellement résolues alimentent automatiquement l'allowlist de contrôle des connexions sortantes.

### 3.2 Points d'Attention
* Les conteneurs nécessitant une protection Egress doivent avoir leur résolveur DNS configuré sur l'adresse de la passerelle Aegis (`nameserver aegis_egress_gateway` ou port `5053`).
* En environnement air-gapped, configurer `EGRESS_UPSTREAM_DNS` vers le résolveur DNS interne de l'entreprise.
