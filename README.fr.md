[🇬🇧 English](README.md) · 🇫🇷 Français

# 🛡️ UHQ Security — addon de sécurité pour UHQ Panel OS

Protège la **connexion**, l'**inscription** et le **mot de passe oublié** par empreinte d'appareil, grâce à **[BloumeID](https://github.com/BloumeSAS/BloumeID)** (open source, Bloume SAS).

## Fonctionnalités

- **[BloumeID](https://github.com/BloumeSAS/BloumeID) uniquement** : votre instance auto-hébergée (MIT). Aucun moteur ni SDK embarqué, aucun tiers contacté
- **Vérification côté serveur** de chaque identification avec la clé secrète du site, résultat à usage unique (pas de rejeu)
- Robots et outils d'automatisation, navigateurs falsifiés, VPN / Tor / proxy / datacenter, règles de blocage BloumeID
- Limite de comptes et d'inscriptions par appareil, appareils bannis
- Mode **observation** ou **protection active**, administrateurs jamais enfermés dehors, politique « laisser passer si indisponible »
- Journal des événements, liste des appareils, pages « Tester mon navigateur » et « Sécurité du compte »
- Badge « Protégé par BloumeID » sous les formulaires (option)

## Configuration (obligatoire)

1. Déployez BloumeID depuis **https://github.com/BloumeSAS/BloumeID** (Docker Compose / Coolify).
2. Dans sa console, créez un **site** et ajoutez le domaine du panel aux domaines autorisés.
3. Dans le panel : **Paramètres → Extensions → Sécurité (BloumeID)** : URL de l'instance, clé publique (`bid_pub_…`), clé secrète (`bid_sec_…`).
4. Dans **Sécurité (BloumeID) → Tester mon navigateur**, lancez le test.

Sans l'URL et les deux clés, **rien n'est protégé**. Tant que les clés n'ont jamais été vérifiées, l'addon observe seulement : une mauvaise clé ou un domaine oublié ne peut pas enfermer tout le monde dehors.

## Fonctionnement

1. Les pages de connexion chargent `sdk.js` depuis l'addon, qui charge le script de **votre** instance BloumeID.
2. BloumeID identifie le navigateur ; l'addon vérifie le résultat côté serveur, calcule le risque et rend un **jeton à usage unique** (10 min).
3. Le panel joint le jeton à la requête et demande la décision (`allow`, `flag`, `block`). La connexion est vérifiée **après** le mot de passe.

## Mise à jour depuis la 1.x

ThumbmarkJS, FingerprintJS, Fingerprint.com Pro et le mode sans serveur sont supprimés. **Après la mise à jour, la protection reste coupée tant que votre instance BloumeID n'est pas configurée.**

## Installation

Inclus dans l'image du panel (≥ 2.16) : **Extensions → Security → Activer**. Réglages dans **Paramètres → Extensions → Sécurité (BloumeID)** ; suivi dans le menu **Sécurité (BloumeID)**.

Documentation : https://uhq-panel-os-docs.bloume.fr/addons/official/security

## 💛 Sponsors

UHQ Panel OS, ses extensions et BloumeID sont gratuits et open source. Les sponsors financent les serveurs de test, l'hébergement et le temps de développement.

<p align="center">
<a href="https://github.com/sponsors/BloumeSAS"><img src="https://uhq-panel-os-docs.bloume.fr/sponsors.svg" alt="Sponsors" width="800" /></a>
</p>

<p align="center">

[![Sponsor](https://img.shields.io/badge/Sponsor-BloumeSAS-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/BloumeSAS)

</p>

La liste se met à jour automatiquement depuis [GitHub Sponsors](https://github.com/sponsors/BloumeSAS) — voir [tous les sponsors et paliers](https://uhq-panel-os-docs.bloume.fr/sponsors). Contact : sponsor@bloume.fr

## Licence

[MIT](LICENSE) © [Bloume SAS](https://bloume.fr)
