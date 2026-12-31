# Changelog — Shorless PQC & CBOM Scanner

## [v1.1.1] — 2026-12-31 : Correctif Télémétrie Score 100/100 (0 alerte), Filtrage Strict Badge SVG & Workflow CI Séparé
- Correction de la télémétrie SaaS, de l'export CBOM/HTML et des Webhooks lorsqu'un dépôt obtient 0 alerte (Score PQC 100/100 — Grade A) : la sortie anticipée n'ignore plus `--api-key`, `--cbom`, `--report-html` ni `--webhook-url`.
- Correction du filtrage par projet dans `api_badge.php` afin que le badge SVG `project=Shorless/scanner` n'affiche strictement que les scans du dépôt ciblé.
- Ajout de `.shorlessignore` à la racine du dépôt (exclusion de `test_env/*`) et séparation dans `.github/workflows/test-shorless-action.yml` entre l'audit réel du dépôt (badge 100/100) et le self-test local sur les fixtures vulnérables `./test_env`.

## [v1.1.0] — 2026-12-31 : Alignement NSA CNSA 2.0 & Avis PP-26-4956 (--profile cnsa2), Détection Complète Ed25519/X25519/P-256 & Durcissement Auto-Fix P-384
- Ajout du profil normatif CLI `--profile cnsa2` (`-p cnsa2`, variable `SHORLESS_PROFILE=cnsa2` et input `profile` dans `action.yml`) aligné sur la suite NSA CNSA 2.0 et l'avis PP-26-4956 : cible `SecP384r1MLKEM1024` (ML-KEM-1024), `ML-DSA-87`, `SHA-384` et rejet des courbes 256 bits.
- Détection complète des courbes 256 bits fragilisées (`P-256`, `Ed25519 / EdDSA`, `X25519`) sur tous les langages Backend (Python AST, Java, Go, Node.js/TS, C# .NET), jetons JWT (`EdDSA`/`ES256`), dépendances SCA (`pynacl`, `tweetnacl`, `@noble/ed25519`, `ed25519-dalek`), Dockerfiles et clés publiques SSH (`ssh-ed25519`, `ecdsa-sha2-nistp256`).
- Inspection approfondie des certificats X.509 statiques et TLS live (`--check-tls`) : extraction de la courbe elliptique et élévation en risque `CRITIQUE` pour les certificats `P-256` et `Ed25519` (fin de confiance CA P-256 Chrome mars 2027) ainsi qu'alerte sur RSA < 3072 bits.
- Durcissement du moteur `--fix` : Traefik, Nginx et OpenSSH ne rétrogradent plus `P-384` vers `X25519` / `curve25519-sha256` (fallback classique `secp384r1` / `CurveP384` / `ecdh-sha2-nistp384`) et le simulateur `--simulate-mtu` intègre désormais le scénario 5 NSA CNSA 2.0 (`SecP384r1MLKEM1024` + `ML-DSA-87`).

## [v1.0.2] — 2026-11-10 : Formulaire Contact (contact@shorless.io), Assistant IA & Décrochage Conseiller Humain
- Ajout du formulaire de contact commercial et support technique (api_contact.php) envoyant directement les demandes à contact@shorless.io avec accusé de réception client et journalisation Zero-PII.
- Intégration de l'Assistant IA & Support (api_chatbot.php + shorless-assistant-widget.js) entraîné sur l'ensemble des fonctionnalités Shorless.
- Ajout du mode décrochage en 1 clic vers un conseiller humain dans le tchat avec transfert instantané de l'historique de conversation à contact@shorless.io.
- Compatibilité Python 3.14 (installation automatique de setuptools/wheel et gestion tolérante de twine upload --skip-existing).

## [v1.0.1] — 2026-11-04 : Support Bilingue FR/EN (--lang), Barème de Crédits Unifié (500 Crédits Offerts), Conformité CGV/CGU & Suppression RGPD
- Ajout de l'option CLI --lang (-l fr|en) et de la variable d'environnement SHORLESS_LANG=en pour exécuter le scanner, les tableaux Rich et la télémétrie SaaS en Français ou en Anglais.
- Ajout de l'input lang ('fr' ou 'en') dans la GitHub Action officielle (action.yml) et support bilingue complet dans la Console SaaS (dashboard.html) et la documentation.
- Alignement sur le modèle par crédits (500 crédits offerts à l'essai, 5 crédits/scan CI/CD, 15 crédits avec --auto-pr, 1 crédit/sonde TLS) détaillé dans les CGV.
- Ajout du workflow RGPD de suppression définitive de compte et des données associées avec double confirmation (case d'impact + lien sécurisé par email).

## [v0.8.4] — 2026-10-30 : Version initiale Open Source (Apache 2.0)
- Analyse statique AST Python pour détecter les clés RSA-2048, ECDSA P-256, SHA-1 et MD5.
- Inspection des configurations Nginx (`ssl_protocols`, `ssl_ecdh_curve X25519MLKEM768`).
- Génération native de l'inventaire cryptographique au standard OWASP CycloneDX 1.6 (`cbom.json`).
- Mode bloqueur CI/CD (`--ci` / Exit Code 1) pour GitHub Actions et GitLab CI.
