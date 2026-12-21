# Sécurité de MailInlineSign

## Signaler un problème

Utiliser le signalement privé de vulnérabilité de GitHub si disponible, ou le canal de contact
privé d’[Experts Conseils Chanton](https://www.experts-conseils.ch/). Éviter les tickets publics
pour les problèmes sensibles. Fournir des étapes avec des données fictives. Ne transmettre aucun
message de client, mot de passe, fichier de configuration, clé ou certificat personnel.

## Limites et exploitation

- Maintenir Dolibarr, PHP et les bibliothèques système à jour. Vérifier les droits après chaque
  migration et refaire un test après toute modification de transport, d’autorité ou de relais.
- Le serveur PHP, les administrateurs de l’hébergement et la configuration de confiance font
  partie du périmètre de confiance. Utiliser des accès distincts et protéger les sauvegardes.
- Restreindre l’accès HTTP aux seuls fichiers publics. Ne jamais exposer les documents, clés,
  sauvegardes et journaux. Éviter la journalisation des corps des requêtes d’administration.
- Exiger HTTPS. Si un proxy termine TLS, limiter les connexions directes au serveur et faire
  remplacer les en-têtes de protocole entrants par ce proxy.
- La signature S/MIME authentifie le corps MIME. Le contenu reste lisible. L’objet et les
  en-têtes de routage ne sont pas couverts. DKIM et le chiffrement du transport sont distincts.
- La vérification de révocation couvre le certificat du signataire. La liste peut rester en
  cache jusqu’à son échéance. En cas de compromission, bloquer immédiatement les envois,
  révoquer le certificat chez son émetteur et le remplacer. Renouveler les clés de protection
  ne révoque pas le certificat.
- La protection des expéditeurs obligatoires dépend du module activé et de son hook sur les
  envois standard de Dolibarr. Pour une obligation globale, appliquer aussi une politique
  indépendante sur le relais sortant.
- Le module utilise les API OpenSSL de PHP pour les décisions cryptographiques. Le lecteur DER
  interne est limité aux champs nécessaires aux adresses, points de distribution et listes
  complètes directes. La prise en charge des autres profils nécessite une revue et des tests.
  Le module n’a pas fait l’objet d’un audit de sécurité indépendant.
