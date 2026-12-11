# TOP UP GAMING — catalogue de départ

Ce dossier est ajouté sur une branche de travail indépendante : `feature/top-up-gaming-catalog`.
Il ne remplace pas le site actuel et ne déclenche pas de modification de la branche `main`.

## Tarification
Chaque offre possède deux tarifs séparés : `prices.HTG` et `prices.USD`.
Aucune conversion automatique n'est appliquée. Les valeurs sont initialisées à `null` pour éviter d'inventer les tarifs de la boutique. Une offre doit rester inactive tant que les deux tarifs ne sont pas renseignés et validés.

## Jeux
Le catalogue déclare Free Fire, PUBG Mobile, Mobile Legends, Call of Duty Mobile, FC Mobile et Roblox. Les champs d'identification joueur sont indiqués à titre de structure et devront être vérifiés avec le fournisseur de recharge choisi.

## Paiements
NatCash et carte bancaire sont déclarés mais désactivés par défaut. Ne pas les activer avant d'avoir configuré et testé les prestataires marchands, les confirmations serveur et la gestion des remboursements. Ne jamais collecter un PIN NatCash, un mot de passe ou le numéro complet d'une carte.

## Prochaine intégration
Relier ce catalogue à la base de données et à l'interface d'administration existantes après audit de leurs schémas et règles d'accès. Les prix doivent être modifiables uniquement par un administrateur authentifié côté serveur. Le navigateur ne doit jamais être la source de vérité pour le prix facturé.


## Administrateur initial
- Adresse e-mail administrateur souhaitée : `mrclown509ht@gmail.com`.
- Cette adresse est une configuration cible uniquement ; aucun compte n'a été créé et aucun droit admin n'est accordé par ce fichier.
- À l'intégration Firebase Authentication, créer/inviter ce compte via le flux sécurisé Firebase, puis attribuer le rôle admin côté serveur (custom claims) avec un script/opération d'administration protégée. Ne jamais faire confiance à un champ `isAdmin` envoyé par le navigateur.
- Aucun mot de passe, PIN, clé privée ou secret Firebase ne doit être commité dans GitHub.
