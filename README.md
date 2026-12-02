# FreeSurf

Application Flask + SQLite pour collecter des clés publiques NPV Tunnel, avec interface admin protégée.

## Fonctionnalités

- Formulaire public pour soumettre une ou plusieurs clés publiques
- Confirmation animée après soumission
- Espace admin protégé par mot de passe
- Recherche et visualisation des soumissions
- Export en fichier `.txt`

## Installation locale

```bash
pip install -r requirements.txt
python app.py
```

L'application tourne sur `http://0.0.0.0:5000`.

### Identifiants admin par défaut

- Utilisateur : `admin`
- Mot de passe : `admin123`

**Changez-les en production** via les variables d'environnement :

```bash
export SECRET_KEY="une-cle-secrete-tres-longue"
export ADMIN_USER="votre_user"
export ADMIN_PASS="votre_mot_de_passe"
```

## Structure

```
freesurf/
├── app.py
├── requirements.txt
├── templates/
│   ├── index.html
│   ├── login.html
│   └── admin.html
└── data/
    └── freesurf.db   (créé automatiquement)
```

## Déploiement

### Vercel

Ce projet utilise SQLite. Sur Vercel le système de fichiers est éphémère : les données sont perdues à chaque redémarrage de la fonction. Pour un usage sérieux, migrer vers une base externe (PostgreSQL, Turso, PlanetScale, etc.).

Variables d'environnement à configurer sur Vercel :

- `SECRET_KEY`
- `ADMIN_USER`
- `ADMIN_PASS`

## Licence

Usage libre.
