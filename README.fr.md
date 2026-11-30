[🇬🇧 English](README.md) · 🇫🇷 Français

# 🛡️ UHQ Security — addon de sécurité pour UHQ Panel OS

Protège la **connexion**, l'**inscription** et le **mot de passe oublié** par empreinte d'appareil, grâce à **[BloumeID](https://github.com/BloumeSAS/BloumeID)** (open source, Bloume SAS).

## Fonctionnalités

- **BloumeID** ([`@bloume/id`](https://www.npmjs.com/package/@bloume/id)) : 104 signaux, sondes anti-spoof et anti-bot (la même famille de tests de « mensonges » que [CreepJS](https://github.com/abrahamjuliot/creepjs)), inclus et open source
- **ThumbmarkJS** et **FingerprintJS** (open source, télémétrie coupée) inclus en moteurs complémentaires
- **Vérification côté serveur** en option : votre **serveur BloumeID** auto-hébergé et/ou **Fingerprint.com Pro**
- Détection des robots et outils d'automatisation, navigateurs falsifiés (anti-détection), machines virtuelles, Tor
- Limite de comptes et d'inscriptions par appareil, appareils bannis
- Mode **observation** ou **protection active**, administrateurs jamais enfermés dehors, politique « laisser passer si indisponible »
- Journal des événements, liste des appareils, page « Tester mon navigateur », page « Sécurité du compte » pour chaque utilisateur
- Badge « Protégé par BloumeID » sous les formulaires (option)

## Fonctionnement

1. Les pages de connexion du panel chargent `sdk.js` depuis l'addon (même origine, aucun tiers par défaut).
2. Le SDK lance les moteurs ; l'addon calcule le risque et rend un **jeton à usage unique** (10 min).
3. Le panel joint le jeton à la requête et demande la décision à l'addon (`allow`, `flag`, `block`). La connexion est vérifiée **après** le mot de passe.

Les signaux côté navigateur peuvent être falsifiés par un attaquant déterminé : ils rendent les robots et le multi-comptes coûteux ; pour une garantie forte, activez un moteur vérifié côté serveur.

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
