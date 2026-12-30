# Application d'authentification

Ajoute à la double authentification de GRR les applications comme Google Authenticator, Microsoft Authenticator ou FreeOTP. L'utilisateur saisit le code affiché sur son téléphone au lieu d'un code reçu par mail.

La connexion reste protégée même si la boîte mail est piratée, et elle fonctionne encore si le serveur mail est en panne.

## Fonctionnalités

- **Activation par QR code**, créé sur votre serveur : la clé n'est transmise à aucun service externe. Elle peut aussi être saisie à la main.
- **10 codes de secours** à usage unique, affichés une seule fois, pour se connecter sans téléphone. L'utilisateur peut en créer de nouveaux.
- **Usage unique** : un code déjà utilisé est refusé.
- **Application mobile et API** : le code est aussi accepté par `/api/v1/auth/token/verify`.
- **Page de contrôle** : état de la configuration et liste des comptes concernés.

## Prérequis

- GRR 5.0 ou plus récent
- La clé `$gx_cleSecrete` (32 caractères minimum) dans `personnalisation/connect.inc.php`. Les nouvelles installations l'ont déjà.
- Un serveur à l'heure : au-delà de 30 secondes d'écart, les codes sont refusés.

## Installation

1. Dans l'administration de GRR, importez le fichier ZIP du module.
2. Cliquez sur « Installer », puis sur « Activer ».
3. Activez la double authentification dans la page *Page de connexion*. GRR envoie alors un mail de contrôle : l'envoi des mails doit fonctionner à ce moment-là.

Chaque utilisateur configure ensuite son application dans *Mon compte > Double authentification*.

## Téléphone perdu

- L'utilisateur se connecte avec un code de secours, retire l'application, puis en configure une nouvelle.
- Sans code de secours, un administrateur réinitialise la double authentification depuis la fiche de l'utilisateur.

## À savoir

- Le module concerne les comptes locaux, LDAP et IMAP. En SSO, c'est le fournisseur d'identité qui gère le second facteur.
- Si le module est désactivé ou si `$gx_cleSecrete` change, GRR demande un code par mail aux comptes concernés. Un compte sans adresse mail ne peut alors plus se connecter.
- Pour désinstaller complètement, supprimez aussi la table `grr_y_authenticator` (selon votre préfixe).

## Mises à jour

GRR signale les nouvelles versions dans la page des modules, d'après le fichier `maj.json` de la dernière [release](https://github.com/JeromeDevome/GRR-module-Authentificator/releases/latest).

Pour publier une version :

1. Changez `$module_version` dans `infos.php` et ajoutez la version **en tête** de `maj.json`.
2. Envoyez les fichiers sur `main`.
3. Créez une release avec le tag `vX.Y.Z` correspondant : GitHub Actions y ajoute `devome__authenticator.zip` et `maj.json`.

## Licence

GNU GPL v3, voir le fichier [LICENSE](LICENSE).
