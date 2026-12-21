# MailInlineSign 0.6.0 pour Dolibarr

MailInlineSign corrige les références des logos et images collées et propose la signature S/MIME
dans **Configuration → E-mails → Images et signatures S/MIME**. Il utilise le transport standard
**SMTP/SMTPS avec sockets** de Dolibarr 23 ou 24. L’installation conserve les réglages du relais.

**Hébergement mutualisé.** Aucun accès administrateur au serveur, processus externe, Composer
ou paquet tiers supplémentaire n’est requis à l’exécution. Les extensions PHP et les composants
fournis avec Dolibarr suffisent sur un hébergement compatible. Les anciennes options serveur
explicites sont conservées. Une installation neuve peut fonctionner sans modifier `conf.php`.

## Installation

1. Sauvegarder la base, les documents, la configuration et les clés existantes. Pour une mise
   à jour, lire d’abord les consignes de migration ci-dessous.
2. Utiliser le ZIP installable `module_mailinlinesign-0.6.0.zip`. Pour le construire à partir
   de ce dépôt, lancer `python3 package.py` puis `cd dist` et
   `sha256sum -c module_mailinlinesign-0.6.0.zip.sha256`. L’archive de sources GitHub contient
   aussi les tests. Seul le ZIP construit par le script est destiné à Dolibarr.
3. Dans **Configuration → Modules/Applications**, déployer le ZIP puis activer Mailinlinesign.
   Ouvrir l’onglet des e-mails ou la roue dentée avec un compte administrateur interne autorisé.
4. La correction des images est active par défaut. Conserver la conversion des images collées
   `MAIN_MAIL_ADD_INLINE_IMAGES_IF_DATA`. Envoyer une offre fictive avec un PNG collé et un PDF
   pour contrôler la réception. Le module traite les images reconnues par Dolibarr. Les liens
   externes et les messages déjà reçus restent inchangés.

## Personnaliser un compte SMTP

Sans personnalisation, Dolibarr garde ses réglages habituels. Pour un compte personnel,
ouvrir **Utilisateurs et groupes → Utilisateurs → fiche de l’utilisateur → Compte SMTP**.
Un utilisateur interne actif avec le droit 469317 peut gérer son propre compte. Un administrateur
avec le droit 469315 peut aussi configurer le compte d’un utilisateur interne de son entité.
Le droit 469317 est nécessaire pour envoyer avec le compte personnel, même sans certificat.

1. Vérifier l’adresse d’envoi de la fiche. Le formulaire propose cette adresse comme identifiant.
2. Conserver **Utiliser le serveur Dolibarr avec mes identifiants** pour reprendre le serveur,
   le port et le chiffrement des courriels standard. Pour un autre fournisseur, sélectionner
   **Personnaliser le serveur pour ce compte** et ajuster les valeurs préremplies.
3. Saisir le mot de passe SMTP de la boîte mail. **Tester et enregistrer** vérifie la connexion
   chiffrée et l’authentification avant de sauvegarder. **Tester la connexion** seul ne sauvegarde
   rien. Ces tests n’envoient aucun message. Vérifier ensuite la livraison par un envoi de test.
4. Pour revenir aux réglages habituels, confirmer **Retirer la personnalisation**.

Pour une adresse partagée, ouvrir **Configuration → E-mails → Images et signatures S/MIME**,
ajouter les signataires du profil de certificat puis choisir **Configurer le SMTP partagé**.
Les droits 469315 et 469316 sont nécessaires à la configuration. Le compte partagé est
prioritaire sur le compte personnel pour cette adresse. Seuls les signataires délégués avec
le droit 469317 peuvent s’en servir, même lorsque la signature automatique est désactivée.
Retirer la personnalisation avant de supprimer le profil ou son dernier signataire.

En cas d’échec du compte sélectionné, le message est bloqué. Aucun nouvel essai avec
les identifiants généraux. Le mode hérité suit les changements de port et de chiffrement.
Après un changement de nom de serveur ou d’adresse personnelle, vérifier la fiche et
saisir de nouveau le mot de passe. Les profils personnalisés nécessitent un serveur
accessible en IPv4 publique, le port 465, 587 ou 2525, TLS implicite ou STARTTLS avec
certificat valide et une authentification LOGIN ou PLAIN dans Dolibarr. OAuth2 et les
relais privés restent utilisables avec le transport général sans profil personnalisé.

### Copies cachées et retours d’erreur

Dans **Compte SMTP**, les réglages suivants accompagnent les identifiants personnels
ou partagés. Après modification, saisir le mot de passe et choisir **Tester et enregistrer**.

- **Copie à soi-même** utilise l’adresse de la fiche de l’utilisateur qui envoie le message,
  y compris pour un compte partagé. Un administrateur disposant du droit 469315 peut
  ajouter une adresse de copie cachée. Les copies déjà prévues par Dolibarr sont conservées.
  Le module évite de rajouter une adresse déjà destinataire, respecte les exclusions et
  suspend ses copies si Dolibarr impose une destination.
- **Retour des erreurs SMTP** est réservé à cet administrateur. Le choix **Expéditeur**
  conserve le comportement habituel. **Réglage Dolibarr** reprend `MAIN_MAIL_ERRORS_TO`
  ou l’expéditeur si le champ est vide. **Adresse personnalisée** accepte une boîte
  autorisée par le relais. En cas de changement de la valeur héritée, les envois du
  compte sont bloqués jusqu’à une nouvelle validation par l’administrateur.
- Le réglage agit sur `MAIL FROM`. L’expéditeur visible, le certificat, l’adresse de réponse
  et tout en-tête explicite `Errors-To` restent inchangés. Pour une autre adresse de retour,
  le contrôle de connexion demande au relais d’accepter `MAIL FROM`, puis quitte sans
  transmettre de destinataire ni de message. Un relais peut encore réécrire cette adresse
  ou refuser la livraison. Vérifier le `Return-Path` dans la source du message reçu.
- Sans compte SMTP personnalisé, Dolibarr conserve son routage natif. Une adresse renseignée
  uniquement dans le champ global des erreurs ne garantit donc pas la redirection des
  notifications de non-distribution en mode sockets.

## Signer sur un hébergement mutualisé

Consulter **Compatibilité de l’hébergement**. Il faut PHP 8.1 ou supérieur, OpenSSL et Sodium,
le chiffrement des réglages Dolibarr et HTTPS. Les documents doivent être privés, hors du site.
PHP doit pouvoir créer un dossier privé à côté du dossier des documents et utiliser un dossier
temporaire privé. Si les droits d’écriture ou `open_basedir` s’y opposent, demander à
l’hébergeur un chemin autorisé. Ne pas ouvrir les droits des dossiers au public.

Après cinq minutes de session, **Ajouter un certificat**, **Modifier le certificat** et
**Gérer les signataires** vous déconnectent de Dolibarr dans tous les onglets de la session.
Enregistrer d’abord les travaux en cours. Se reconnecter sur la page habituelle de Dolibarr.
Le formulaire choisi s’ouvre pour cinq minutes. Une redirection imposée par Dolibarr ou
l’authentification externe peut toutefois prendre la priorité. Le retour ne transmet ni mot
de passe ni certificat et ne valide aucune modification.

1. Choisir **Ajouter un certificat** et importer le fichier protégé
   .p12 ou .pfx de 1 Mo maximum, avec sa chaîne de certification et l’adresse d’expédition
   exacte. Le profil reste inactif. La racine doit être approuvée par le magasin de confiance
   OpenSSL de PHP. Les certificats du fichier importé ne deviennent jamais des racines de confiance.
2. Pour signer vous-même, cocher **M’autoriser à signer avec ce certificat** avant
   l’import. Avec un certificat déjà enregistré, choisir **Modifier le certificat**,
   fournir à nouveau le fichier et son mot de passe, puis cocher la même case.
   Pour les autres comptes, choisir **Gérer les signataires**. Chaque signataire doit
   aussi disposer du droit de signature Dolibarr.
3. Avec un administrateur autorisé à signer, utiliser **M’envoyer un test signé**.
   Le destinataire principal doit correspondre à l’adresse de sa fiche. Si des copies cachées
   automatiques supplémentaires sont configurées, cocher la confirmation pour leur envoyer
   aussi ce test. Si les copies changent, recharger la page. Une destination forcée ou le
   remplacement d’une adresse du test bloque l’envoi. Vérifier la signature et les images
   à réception. Un relais qui réécrit le message peut invalider la signature.
4. Confirmer **Activer**. Dès lors les envois standard de l’adresse sont bloqués si le message
   ne peut être signé ou si le compte est sans autorisation. Vérifier les tâches automatiques.
   Contrôler les alertes à 30, 15 et 7 jours et renouveler avant l’échéance.

### Administrateur unique

Un administrateur interne actif peut s’autoriser à signer depuis l’adresse de sa fiche ou
l’adresse principale de l’entreprise de l’entité courante (MAIN_INFO_SOCIETE_MAIL). Il doit
disposer des trois droits du module. L’option est facultative et décochée par défaut.
Le certificat doit couvrir l’adresse d’expédition saisie. Un alias ou une adresse de réponse
ne suffit pas. Pour toute autre adresse, un autre administrateur doit accorder la délégation.

L’opération est journalisée. Un remplacement conserve les autres signataires et l’état
d’activation. Les délégations restent attachées aux comptes après un changement d’adresse.
Les revoir lors de tout changement de responsable ou d’adresse.

### Renouveler un certificat

Obtenir le nouveau fichier .p12 ou .pfx auprès de l’autorité de certification. Dans le
profil de l’adresse, choisir **Renouveler le certificat** dès l’alerte à 30 jours ou
**Modifier le certificat** plus tôt. Joindre le fichier, saisir son mot de passe et choisir
**Valider le certificat**. La liste de révocation peut rester vide pour le contrôle automatique.
Aucune suppression ni désactivation préalable n’est nécessaire.

L’adresse est conservée. En cas de refus du nouveau fichier, le certificat précédent
reste enregistré et reste soumis aux contrôles habituels de validité et de révocation.
Vérifier la nouvelle date d’expiration et envoyer un test signé depuis ce profil.

### Révocation

Le module vérifie la chaîne avec [OpenSSL PHP](https://www.php.net/manual/fr/function.openssl-x509-checkpurpose.php).
Après validation, il cherche une liste de révocation signée dans le cache privé. À défaut ou à
expiration, cURL peut interroger les points de distribution HTTP ou HTTPS du certificat. Le module
utilise des adresses IPv4 publiques contrôlées et fixées pour la requête, sans redirection.
Seule l’URL publique de la liste est consultée. L’autorité peut observer cette requête.

Laisser le champ de liste vide pour le téléchargement automatique. Le module accepte les
listes complètes jusqu’à 32 Mio, y compris celles qui dépassent 16 Mio. Sur un mutualisé,
les limites PHP d’envoi de fichiers et de taille du formulaire concernent l’ajout manuel.

Si le téléchargement échoue, ouvrir **Liste de révocation facultative** lors de l’import ou du
remplacement et joindre la liste officielle de l’autorité (.crl, .der ou .pem, 32 Mio maximum).
Pour actualiser manuellement une liste, utiliser **Modifier le certificat** avec le même fichier
et la nouvelle liste. Les délégations et l’activation sont conservées.

Les listes complètes directes signées RSA PKCS#1 v1.5 ou ECDSA avec SHA-256, SHA-384 ou SHA-512
sont acceptées. Le nom DER de l’émetteur doit correspondre exactement. Les listes indirectes,
delta ou limitées à un périmètre et les certificats avec OCSP seul sans liste utilisable ne sont
pas pris en charge. Une liste absente, invalide ou périmée bloque la signature. Un certificat
révoqué est refusé. Voir les [limites de sécurité](SECURITY.md).

## Autorisations et mise à jour

Les identifiants appartiennent à la [plage réservée à Experts Conseils Chanton](https://wiki.dolibarr.org/index.php/List_of_modules_id).
Le module porte le numéro `469315`. L’activation vérifie les conflits de définition des droits.

| Identifiant | Autorisation |
| --- | --- |
| 469315 | Administrer les certificats et les images |
| 469316 | Gérer les délégations |
| 469317 | Signer avec une adresse déléguée |

**Depuis 0.5.0**, installer le ZIP sans migration du coffre. Les comptes existants gardent
l’expéditeur comme adresse de retour et les copies Dolibarr. Pour adopter l’adresse de retour
globale, sélectionner **Réglage Dolibarr** dans le compte SMTP et valider avec le relais.

**Depuis les versions 0.4.x**, mettre à jour le module et vérifier les droits et un envoi de test.
Le format du coffre et les identifiants des droits restent inchangés. En cas d’échec initial
sur une grande liste, refaire l’import du certificat en laissant le champ de liste vide.

**Depuis 0.3.0**, suspendre les envois, noter les droits utilisateurs et groupes, désactiver
l’ancienne version, installer puis réactiver. Les anciens numéros pilotes 497613 à 497615
sont remplacés. Réattribuer explicitement les trois nouveaux droits. Vérifier les délégations
et tester chaque adresse avant de reprendre les envois. Le format du coffre reste compatible.
Conserver les éventuelles constantes serveur déjà en place, en particulier le dossier des clés.

**Depuis 0.2.0**, suivre ces étapes puis choisir **Migrer le coffre 0.2.0** avec les deux droits
de gestion et une connexion récente. Les envois standard restent bloqués jusqu’à la migration.
Les profils serveur 0.1.0 définis par `MAILINLINESIGN_PROFILES` et `MAILINLINESIGN_KEY_DIR`
restent en lecture seule. Éviter les doublons d’adresse.

### Sauvegardes et politique serveur

Conserver ensemble une sauvegarde cohérente de la base, de la configuration, des documents cachés
`DOL_DATA_ROOT/.mailinlinesign-<entité>` et du dossier frère `.mailinlinesign-keys-<empreinte>`
ou du dossier privé déjà configuré. Restreindre séparément les accès. L’empreinte dépend du chemin
absolu des documents. Après déplacement, désigner explicitement l’ancien dossier privé avec
`MAILINLINESIGN_PROTECTION_DIR` ou restaurer les clés au nouvel emplacement. Le mot de passe
d’import n’est pas conservé. Sauvegarder de nouveau après une rotation des clés de protection.
Le journal local contient notamment les opérations, dates UTC, acteurs et empreintes d’adresses.

Les options existantes `MAILINLINESIGN_CA_FILE` et `MAILINLINESIGN_CRL_FILE` permettent de
conserver des fichiers PEM administrés sur le serveur. Leur renouvellement reste manuel.
Pour imposer la signature d’une adresse dans l’entité 1, l’option serveur facultative est
`define('MAILINLINESIGN_REQUIRED', [1 => ['offres@example.org']]);`. La désactivation du module
rétablit l’envoi natif et peut laisser partir des messages non signés. En cas de retour arrière,
suspendre les envois et restaurer la version et ses sauvegardes correspondantes.

## Intégration et contrôles

La CI GitHub Actions vérifie les fichiers PHP, les conventions Dolibarr, les envois locaux
et la reproductibilité du ZIP. Les tests TLS utilisent des certificats fictifs et ne contactent
aucun fournisseur de messagerie. Le ZIP exclut la CI et les tests.

Le hook `completeTabsHead` complète les onglets produits par `email_admin_prepare_head`. Le hook `sendMail` du contexte mail intervient avant l’envoi par CMailFile. Les contextes emailing, ticket et réinitialisation de mot de passe restent hors périmètre. Les profils avec signature obligatoire bloquent un transport standard incompatible.

Le correctif associe l’adresse CID du HTML à un Content-ID unique avec domaine et sans espace final, selon la [RFC 2392](https://www.rfc-editor.org/rfc/rfc2392.html). Sans signature, seuls les couples de références sont réécrits. Pour la [signature S/MIME](https://www.rfc-editor.org/rfc/rfc8551.html#section-3.5.3), le module prépare une entité MIME avec les composants de Dolibarr et relit les pièces jointes locales. SMTPs conserve le transport. En l’absence d’accesseur des options TLS et socket des versions 23 et 24, le module lit leur champ privé `_options` par réflexion. Requalifier après mise à jour du cœur ou ajout d’un module qui remplace l’envoi.

Depuis les sources, lancer `tests/run.sh /chemin/absolu/vers/htdocs --smtp` avec Bash, PHP avec cURL, Python 3, GNU date et OpenSSL 3 pour générer les certificats synthétiques. Sans `--smtp`, les tests restent hors connexion. Les tests utilisent des données synthétiques, un bootstrap simulé et les classes natives. Le collecteur facultatif écoute sur la boucle locale sans relais. Construire le ZIP par `python3 package.py`. Les tests et certificats sont exclus du paquet.

## Licence

Copyright © 2026 Experts Conseils Chanton. MailInlineSign est distribué sous
[GNU GPL version 3 ou ultérieure](LICENSE) (GPL-3.0-or-later), sans garantie.
Dolibarr, ses composants MIME et les extensions PHP restent fournis par l’installation hôte.
Le ZIP n’embarque aucune bibliothèque externe.
