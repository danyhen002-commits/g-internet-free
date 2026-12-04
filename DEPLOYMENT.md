# Mise en ligne — G-Internet Free

## Option recommandée
Le projet est préparé pour un hébergement Node.js avec Docker et un disque persistant. Le fichier `render.yaml` peut être utilisé avec Render.

### Variables obligatoires
- `ADMIN_PHONE` : numéro administrateur
- `ADMIN_PASSWORD` : mot de passe administrateur fort
- `SESSION_SECRET` : secret de session long et aléatoire (Render peut le générer)

### Important
SQLite et les sessions sont stockés dans `/app/data`. Le disque persistant doit être activé pour conserver les comptes, commandes et sessions après redémarrage.

## Paiements
Le site propose déjà les choix Orange Money, MTN MoMo et WhatsApp et enregistre une éventuelle référence de transaction. L'encaissement automatique nécessite les identifiants/API marchands fournis par les opérateurs. Ne jamais mettre ces secrets dans le code ou dans Git.

Orange Cameroun propose actuellement une offre Paiement Web Orange Money et un environnement développeur/API. Pour l'activation, utiliser le portail officiel Orange Developer/OM Business.

Pour MTN MoMo, obtenir d'abord le statut/compte partenaire et les accès API nécessaires auprès de MTN Cameroun.

## Domaine
Après déploiement, acheter/associer un domaine, puis activer HTTPS. Exemple : `ginternetfree.com`.
