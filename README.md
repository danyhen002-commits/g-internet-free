# G-Internet Free — version 3

Plateforme Node.js/Express + SQLite pour G-Internet Free.

## Inclus
- Comptes clients
- Commandes et historique
- Tableau de bord administrateur
- Gestion des pass et des prix
- Gestion des commandes et statuts
- Suivi du statut de paiement
- Choix Orange Money / MTN MoMo / WhatsApp
- Sessions persistantes SQLite
- Docker + configuration Render
- Design responsive mobile/PC

## Lancer localement
```bash
npm install
ADMIN_PHONE=696158180 ADMIN_PASSWORD='CHANGEZ-MOI' SESSION_SECRET='UN-SECRET-LONG' npm start
```
Puis ouvrir http://localhost:3000

## Production
Voir `DEPLOYMENT.md`.

**Sécurité :** changez le mot de passe administrateur avant toute mise en ligne. Utilisez HTTPS et ne publiez jamais les secrets API dans le dépôt.
