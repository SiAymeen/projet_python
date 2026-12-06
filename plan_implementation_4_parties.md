# Plan de développement et d'implémentation en 4 parties
## Gestionnaire de mots de passe local — Python pour la cybersécurité

**Documents de référence :** `Cahier des charges.pdf` et `Diagrammes(1).pdf`  
**But :** répartir le travail de programmation en quatre lots concrets, avec les fichiers à créer, les fonctions à coder, les dépendances, les tests et les livrables. Ce document est un plan d'implémentation, pas une simple répartition thématique.

---

# 0. Organisation générale

Chaque partie correspond à un lot de développement attribuable à un membre ou réalisable comme une étape. Chaque lot doit produire du code exécutable et testable.

| Partie | Lot de développement | Résultat concret |
|---|---|---|
| 1 | Coffre : cryptographie, fichier et entrées | Un coffre local chiffré qui peut être créé, ouvert, modifié et sauvegardé |
| 2 | Authentification TOTP, générateur et vérification HIBP | Les mécanismes de connexion à deux facteurs et les outils de mots de passe |
| 3 | Évaluation intelligente : caractéristiques, modèle ML, zxcvbn et Markov | Un évaluateur fonctionnel et un notebook d'expérimentation |
| 4 | Application : CLI, audit, sécurité d'usage, intégration et validation | Une application intégrée, testée et démontrable |

La partie 1 doit fournir rapidement une interface stable. Les parties 2 et 3 peuvent avancer en parallèle avec des données fictives et des interfaces simulées. La partie 4 prépare l'application finale et intègre les modules au fur et à mesure de leur livraison.

---

# PARTIE 1 — Développer le coffre local et le stockage sécurisé

**Besoins couverts : BF1, BF4 et BF5.**

## Objectif

Coder la base du projet : création du fichier `vault.bin`, dérivation de la clé avec Argon2id, chiffrement AES-256-GCM, lecture/écriture du coffre et gestion des entrées.

## 1.1 Fichiers à créer

```text
src/password_manager/
├── crypto.py
├── vault.py
└── entries.py
tests/
├── test_crypto.py
├── test_vault.py
└── test_entries.py
```

## 1.2 Étapes d'implémentation

### Étape 1 — Définir le format du coffre

Définir un format documenté contenant :
- version du format ;
- sel Argon2id ;
- paramètres Argon2id ;
- nonce AES-GCM ;
- contenu chiffré et tag d'authentification.

L'en-tête doit être authentifié comme données associées AES-GCM. Il doit être possible de lire les paramètres nécessaires à la dérivation de la clé avant le déchiffrement.

**Livrable :** `docs/format_coffre.md` avec la structure exacte et un exemple fictif.

### Étape 2 — Coder `crypto.py`

Utiliser `argon2-cffi` et `cryptography`. Ne pas réimplémenter les primitives cryptographiques.

Fonctions à développer :
```python
def deriver_cle(mot_de_passe_maitre: str, sel: bytes) -> bytes:
    ...

def chiffrer(cle: bytes, donnees: bytes, aad: bytes):
    ...

def dechiffrer(cle: bytes, nonce: bytes, contenu: bytes, aad: bytes) -> bytes:
    ...
```

Paramètres Argon2id prévus dans le cahier des charges : mémoire 64 Mo, 3 itérations et 4 fils.

### Étape 3 — Coder `vault.py`

Créer la classe `Coffre` et les opérations :
```python
class Coffre:
    def creer(self, mot_de_passe_maitre: str): ...
    def ouvrir(self, mot_de_passe_maitre: str): ...
    def sauvegarder(self): ...
    def verrouiller(self): ...
```

À implémenter :
- création du sel aléatoire et dérivation de la clé ;
- initialisation du contenu ;
- lecture de l'en-tête et déchiffrement à l'ouverture ;
- sauvegarde avec un nonce neuf de 96 bits ;
- écriture atomique via fichier temporaire puis renommage ;
- copie de sauvegarde `.bak` ;
- droits du fichier à 600 lorsque le système le permet.

### Étape 4 — Coder la gestion des entrées

Créer une structure `Entree` et les opérations :
```python
def ajouter_entree(entree): ...
def obtenir_entree(entree_id): ...
def modifier_entree(entree_id, nouvelles_donnees): ...
def supprimer_entree(entree_id): ...
def rechercher_entrees(terme): ...
```

Une entrée contient au minimum : site, identifiant, mot de passe, URL et notes. Ajouter un identifiant stable. Toute modification est persistée par le coffre chiffré ; aucune entrée n'est écrite en clair dans un fichier séparé.

## 1.3 Tests à écrire

- Dérivation avec les paramètres attendus.
- Chiffrement puis déchiffrement d'un contenu.
- Échec du déchiffrement si un octet chiffré ou une donnée associée est modifié.
- Nonce différent à chaque sauvegarde.
- Mot de passe maître absent du fichier.
- Création, réouverture et conservation des entrées.
- Ajout, modification, suppression et recherche.
- Écriture atomique et sauvegarde.

## 1.4 Conditions de livraison

- `vault.bin` est créé sans données en clair.
- Un coffre valide peut être rouvert.
- Un fichier altéré est rejeté.
- Les entrées restent identiques après fermeture/réouverture.
- L'API de `Coffre` et les structures de données sont documentées.

**À transmettre aux autres parties :** classes `Coffre` et `Entree`, signatures des méthodes, format des données et tests d'utilisation.

---

# PARTIE 2 — Développer TOTP, le générateur et la vérification HIBP

**Besoins couverts : BF2, BF3, BF6 et BF7.**

## Objectif

Coder les fonctionnalités de sécurité d'accès et les outils permettant de générer et de vérifier les mots de passe.

## 2.1 Fichiers à créer

```text
src/password_manager/
├── totp.py
├── generator.py
└── hibp.py
tests/
├── test_totp.py
├── test_generator.py
└── test_hibp.py
```

## 2.2 Étapes d'implémentation

### Étape 1 — Coder `totp.py`

Utiliser `pyotp` et `qrcode`.

Fonctions à développer :
```python
def generer_secret_totp() -> str: ...
def generer_uri_totp(secret: str, nom_compte: str) -> str: ...
def generer_qr_code(uri: str, chemin: str): ...
def verifier_code_totp(secret: str, code: str) -> bool: ...
```

Parcours :
1. générer le secret ;
2. générer l'URI `otpauth` ;
3. produire le QR code ;
4. demander un premier code à l'utilisateur ;
5. activer le TOTP uniquement si le code est valide ;
6. stocker le secret TOTP dans les données chiffrées du coffre, jamais dans un fichier séparé en clair.

### Étape 2 — Relier TOTP à l'ouverture du coffre

Respecter la séquence UML :
1. lire l'en-tête ;
2. dériver la clé avec Argon2id ;
3. déchiffrer et authentifier le contenu ;
4. récupérer le secret TOTP depuis le contenu déchiffré ;
5. vérifier le code saisi avec une tolérance de 30 secondes ;
6. autoriser l'accès seulement après validation.

Le mauvais mot de passe maître et le mauvais code doivent produire un message générique. Prévoir un délai croissant après trois tentatives échouées.

En attendant l'API de la partie 1, développer `totp.py` de manière isolée avec un secret fictif.

### Étape 3 — Coder `generator.py`

Utiliser le module standard `secrets`.

Fonctions à développer :
```python
def generer_mot_de_passe(
    longueur: int,
    minuscules: bool = True,
    majuscules: bool = True,
    chiffres: bool = True,
    symboles: bool = True,
    exclure_ambigus: bool = False
) -> str: ...

def generer_phrase_de_passe(nombre_mots: int) -> str: ...
```

À respecter :
- longueur de 8 à 64 caractères ;
- choix des classes de caractères ;
- exclusion optionnelle des caractères ambigus ;
- phrases de passe à partir d'une liste de mots de type Diceware ;
- refus des configurations impossibles ;
- tirage via `secrets`.

### Étape 4 — Coder `hibp.py`

Utiliser `requests` et l'API Pwned Passwords en mode k-anonymat.

Fonction à développer :
```python
def verifier_fuite(mot_de_passe: str) -> dict:
    """Retourne le statut et le nombre d'apparitions."""
```

Algorithme :
1. calculer localement le SHA-1 du mot de passe ;
2. séparer les 5 premiers caractères (préfixe) ;
3. conserver les 35 caractères restants (suffixe) ;
4. envoyer uniquement le préfixe en HTTPS ;
5. recevoir les suffixes associés ;
6. comparer localement le suffixe complet ;
7. retourner le nombre d'apparitions.

Prévoir délai d'attente, erreurs réseau et mode hors ligne. Distinguer « aucune apparition trouvée » de « vérification indisponible ».

## 2.3 Tests à écrire

- Génération d'un secret TOTP et validation d'un code.
- Code TOTP invalide ou expiré rejeté.
- QR code produit à partir d'une URI valide.
- Génération avec différentes combinaisons de classes.
- Longueurs minimale et maximale.
- Caractères ambigus exclus lorsque demandé.
- Phrases de passe composées de mots de la liste.
- Vérifier que le générateur utilise `secrets`.
- HIBP : découpage préfixe/suffixe.
- API simulée : seul le préfixe est transmis.
- Panne réseau : statut « indisponible ».

## 2.4 Conditions de livraison

- TOTP activable avec QR code et premier code valide.
- Vérification TOTP utilisable par l'ouverture.
- Générateur paramétrable et testé.
- HIBP ne reçoit jamais le mot de passe complet.
- Fonctions et formats de retour documentés.

**À transmettre :** fonctions TOTP, générateur, HIBP et exemples d'appel.

---

# PARTIE 3 — Développer l'évaluation intelligente et le modèle de Markov

**Besoins couverts : BF8, BF9 et BF10.**

## Objectif

Construire l'évaluateur de robustesse, entraîner le modèle, le comparer à `zxcvbn` et réaliser les expérimentations dans le notebook.

## 3.1 Fichiers à créer

```text
src/password_manager/
├── strength.py
└── markov.py
notebooks/
└── evaluation_robustesse.ipynb
data/
└── README.md
models/
└── README.md
tests/
├── test_strength.py
└── test_markov.py
```

## 3.2 Étapes d'implémentation

### Étape 1 — Préparer les données

- sélectionner des listes publiques de mots de passe (extraits de SecLists) ;
- ne conserver aucune donnée personnelle, aucun identifiant ni aucune adresse ;
- nettoyer les données ;
- définir les étiquettes/classes de robustesse ;
- séparer entraînement et test ;
- documenter provenance et prétraitement.

Le jeu de test ne doit pas servir à ajuster le modèle.

### Étape 2 — Extraire les caractéristiques

Créer :
```python
def extraire_caracteristiques(mot_de_passe: str) -> dict:
    ...
```

Caractéristiques prévues :
- longueur ;
- minuscules, majuscules, chiffres et symboles ;
- entropie ;
- motifs de clavier ;
- mots du dictionnaire ;
- années ;
- répétitions ;
- substitutions de type leetspeak ;
- probabilité du modèle de Markov.

### Étape 3 — Entraîner le modèle

Dans `strength.py` :
- choisir Random Forest ou Gradient Boosting ;
- entraîner avec `scikit-learn` ;
- sauvegarder et recharger le modèle ;
- produire un score de 0 à 4 ;
- fournir une explication lisible.

Interface à exposer :
```python
def evaluer_robustesse(mot_de_passe: str) -> dict:
    """
    Retourne au minimum un score de 0 à 4 et une explication.
    """
```

Objectif de performance du cahier des charges : évaluation en moins de 100 ms.

### Étape 4 — Comparer avec zxcvbn

Sur le même jeu de test :
- exécuter le modèle développé ;
- exécuter `zxcvbn` ;
- calculer le taux d'accord ;
- produire une matrice de confusion ;
- calculer la corrélation de Spearman ;
- commenter des exemples de désaccord.

### Étape 5 — Implémenter `markov.py`

Développer un modèle de Markov sur les caractères, d'ordre 3 :
- entraîner sur une moitié de la liste publique ;
- tester sur l'autre moitié ;
- estimer le nombre d'essais nécessaires pour deviner les mots de passe du jeu de test ;
- présenter les estimations pour les seuils de \(10^6\) et \(10^9\) essais ;
- documenter les limites de l'estimation.

Ce modèle sert uniquement à l'évaluation pédagogique de la robustesse.

### Étape 6 — Réaliser le notebook

Le notebook doit présenter :
1. chargement des données ;
2. nettoyage et préparation ;
3. extraction des caractéristiques ;
4. entraînement ;
5. évaluation sur le jeu de test ;
6. comparaison avec `zxcvbn` ;
7. matrice de confusion et métriques ;
8. analyse des désaccords ;
9. résultats du modèle de Markov ;
10. graphiques et conclusion.

## 3.3 Tests à écrire

- Extraction correcte des caractéristiques.
- Gestion des chaînes vides et des entrées limites.
- Score toujours compris entre 0 et 4.
- Chargement du modèle sauvegardé.
- Reproductibilité de l'entraînement avec une graine fixée.
- Séparation des données d'entraînement et de test.
- Modèle Markov d'ordre 3 évalué sur la partition de test.
- Temps d'évaluation mesuré.

## 3.4 Conditions de livraison

- `strength.py` évalue sans relancer l'entraînement.
- Le résultat comporte un score et une explication.
- Le notebook présente les résultats demandés.
- La comparaison avec `zxcvbn` utilise le même jeu de test.
- Le modèle Markov est documenté et évalué sur des données séparées.

**À transmettre :** fonction `evaluer_robustesse`, fonctions Markov, modèle entraîné, notebook et résultats.

---

# PARTIE 4 — Développer la CLI, l'audit et intégrer l'application

**Besoins couverts : BF11, BF12 et BF13 (interface graphique optionnelle), ainsi que l'intégration de BF1 à BF10.**

## Objectif

Assembler les modules des trois premières parties dans une application utilisable. Développer l'interface en ligne de commande, l'audit et les fonctions transversales de sécurité d'usage, puis valider les exigences du projet.

## 4.1 Fichiers à créer

```text
src/password_manager/
├── audit.py
├── cli.py
└── __main__.py
tests/
└── test_integration.py
README.md
requirements.txt
.gitignore
```

## 4.2 Étapes d'implémentation

### Étape 1 — Construire la CLI

La CLI orchestre les modules existants. Elle ne réimplémente pas le chiffrement, TOTP, HIBP ou les modèles.

| Commande | Action | Modules appelés |
|---|---|---|
| `init` | Créer le coffre et configurer le mot de passe maître | `vault`, `crypto` |
| `unlock` | Ouvrir le coffre et demander TOTP | `vault`, `crypto`, `totp` |
| `add` | Ajouter une entrée, éventuellement générée | `entries`, `generator`, `strength`, `vault` |
| `get` | Consulter une entrée | `entries`, `vault` |
| `list` | Lister les sites/identifiants sans révéler les mots de passe | `entries`, `vault` |
| `gen` | Générer un mot de passe ou une phrase de passe | `generator` |
| `check` | Vérifier un mot de passe avec HIBP | `hibp` |
| `audit` | Analyser les entrées du coffre | `audit`, `strength`, `hibp` |
| `--help` | Afficher l'aide | `cli` |

Ajouter une confirmation avant suppression et masquer les mots de passe dans les affichages par défaut.

### Étape 2 — Implémenter `audit.py`

L'audit parcourt les entrées et détecte :
- mots de passe faibles à partir de `strength.py` ;
- mots de passe réutilisés ;
- mots de passe présents dans les fuites via `hibp.py`.

Afficher le site ou l'identifiant concerné, le type de problème et une recommandation. Ne jamais afficher le mot de passe en clair dans le rapport.

L'audit réutilise l'évaluateur et le vérificateur des fuites : ne pas recopier leurs algorithmes.

### Étape 3 — Ajouter la sécurité d'usage

- vider le presse-papiers 20 secondes après la copie ;
- verrouiller automatiquement le coffre après 5 minutes d'inactivité ;
- masquer les mots de passe à l'écran ;
- ne jamais écrire les secrets dans les logs ;
- afficher des erreurs génériques pour les échecs d'authentification.

Utiliser `pyperclip` pour le presse-papiers.

### Étape 4 — Interface Tkinter (optionnelle)

Si le temps le permet, créer une interface simple pour :
- ouverture du coffre ;
- saisie TOTP ;
- affichage des entrées ;
- ajout, modification et suppression ;
- génération et évaluation ;
- vérification HIBP et audit.

La CLI reste le livrable principal. Tkinter est optionnel.

### Étape 5 — Intégrer les modules

- connecter la CLI à `Coffre` ;
- connecter TOTP au parcours d'ouverture ;
- connecter le générateur à l'ajout d'entrée ;
- afficher le score de robustesse à la saisie ;
- connecter HIBP à `check` et à l'audit ;
- connecter l'audit aux entrées du coffre ;
- gérer les erreurs et le mode hors ligne.

Respecter les quatre séquences UML : ouverture du coffre, ajout d'une entrée avec mot de passe généré, vérification des fuites et évaluation de robustesse.

### Étape 6 — Valider la livraison

- exécuter tous les tests `pytest` ;
- vérifier Ubuntu 24.04 et Windows 11 ;
- tester le mode hors ligne ;
- mesurer les performances ;
- lancer `flake8` ;
- finaliser `requirements.txt` ;
- rédiger le README ;
- préparer le rapport et la démonstration.

## 4.3 Tests à écrire

- Parcours `init` → `unlock` → TOTP → `add` → `list` → `get`.
- Parcours `gen` puis évaluation.
- `check` avec service disponible puis indisponible.
- Audit d'un coffre de démonstration avec mots de passe fictifs faibles, réutilisés et divulgués.
- Presse-papiers vidé après 20 secondes.
- Verrouillage après 5 minutes d'inactivité.
- Aucun mot de passe affiché dans `list` ou dans les logs.
- Tests d'intégration et de non-régression.

## 4.4 Conditions de livraison

- Application utilisable depuis la ligne de commande.
- Fonctionnalités essentielles accessibles.
- Audit fonctionnel.
- Sécurité d'usage implémentée.
- README, dépendances, tests et démonstration reproductible.

---

# 5. Contrats d'intégration entre les parties

Ces contrats doivent être décidés avant le développement parallèle.

| Fournisseur | Interface à livrer | Utilisateur |
|---|---|---|
| Partie 1 | `Coffre.creer()`, `Coffre.ouvrir()`, `Coffre.sauvegarder()`, `Coffre.verrouiller()` et opérations d'entrées | Parties 2 et 4 |
| Partie 2 | Fonctions TOTP, `generer_mot_de_passe()`, `verifier_fuite()` | Partie 4 |
| Partie 3 | `evaluer_robustesse()` et fonctions du modèle Markov | Partie 4 |
| Partie 4 | CLI, audit et tests d'intégration | Application finale |

## Format commun d'une entrée

```python
{
    "id": "identifiant-unique",
    "site": "exemple.com",
    "identifiant": "utilisateur_fictif",
    "mot_de_passe": "secret_fictif",
    "url": "https://exemple.com",
    "notes": "",
}
```

## Format de retour conseillé pour l'évaluateur

```python
{
    "score": 3,
    "explication": [
        "Longueur satisfaisante",
        "Motif prévisible détecté"
    ]
}
```

## Format de retour conseillé pour HIBP

```python
{
    "statut": "ok",  # ou "indisponible"
    "apparitions": 0
}
```

Ces formats sont des conventions d'implémentation proposées pour faciliter l'intégration ; ils ne sont pas imposés textuellement par les documents sources.

---

# 6. Dépendances et ordre de travail

```text
PARTIE 1 : crypto.py ──> vault.py ──> entries.py
                              │
                              └──────────────────┐
                                                 ▼
PARTIE 2 : totp.py + generator.py + hibp.py ─────┤
                                                 ├──> PARTIE 4 : CLI + audit + intégration
PARTIE 3 : strength.py + markov.py + notebook ───┤
                                                 ▼
                                           TESTS FINAUX
```

## Travail réalisable en parallèle

- Partie 1 : développer le coffre et publier tôt ses signatures.
- Partie 2 : développer TOTP, générateur et HIBP avec tests simulés.
- Partie 3 : préparer les données, le notebook, les caractéristiques et les modèles indépendamment du coffre.
- Partie 4 : préparer la structure CLI, l'aide, les commandes et les tests avec services simulés ; brancher les vrais modules dès leur livraison.

## Synchronisations obligatoires

1. **Début :** décider du format du coffre, du format d'une entrée et des signatures publiques.
2. **Après la partie 1 :** tester ouverture, sauvegarde et CRUD depuis les autres modules.
3. **Après les parties 2 et 3 :** figer les formats de retour TOTP, HIBP et évaluation.
4. **Intégration :** exécuter les scénarios UML de bout en bout.
5. **Avant livraison :** lancer tous les tests et vérifier les exigences non fonctionnelles.

---

# 7. Planning de développement de référence

Le calendrier indicatif du cahier des charges est conservé :

| Période | Étape |
|---|---|
| 30/11 – 06/12/2026 | Analyse et cahier des charges |
| 07/12 – 13/12/2026 | Conception : format du coffre, modules et UML |
| 14/12 – 22/12/2026 | Développement 1 : coffre Argon2id + AES-GCM et gestion des entrées |
| 23/12 – 30/12/2026 | Développement 2 : TOTP, HIBP et générateur |
| 31/12/2026 – 09/01/2027 | Développement 3 : modèle de robustesse, zxcvbn et Markov |
| 10/01 – 13/01/2027 | Développement 4 : CLI/Tkinter, audit et analyse de sécurité du stockage |
| 14/01 – 18/01/2027 | Tests et corrections |
| 19/01 – 24/01/2027 | Rapport et préparation de la soutenance |

Cette répartition suit les quatre lots de développement du planning d'origine, en détaillant le travail de programmation de chacun.

---

# 8. Définition de « terminé » pour le projet

- [ ] Créer un coffre avec un mot de passe maître d'au moins 12 caractères.
- [ ] Activer TOTP et scanner le QR code.
- [ ] Ouvrir le coffre avec mot de passe maître et code TOTP.
- [ ] Ajouter une entrée avec un mot de passe saisi ou généré.
- [ ] Consulter, modifier, rechercher et supprimer une entrée.
- [ ] Fermer et rouvrir le coffre sans perdre les données.
- [ ] Détecter un fichier de coffre modifié.
- [ ] Vérifier un mot de passe via HIBP sans transmettre le mot de passe complet.
- [ ] Générer des mots de passe et phrases de passe selon les paramètres.
- [ ] Afficher un score de robustesse de 0 à 4 avec explication.
- [ ] Comparer le modèle à `zxcvbn` dans le notebook.
- [ ] Présenter les résultats du modèle Markov d'ordre 3.
- [ ] Exécuter l'audit des mots de passe faibles, réutilisés et divulgués.
- [ ] Vider le presse-papiers après 20 secondes et verrouiller après 5 minutes d'inactivité.
- [ ] Exécuter les tests `pytest` et vérifier la portabilité.

## Livrables finaux

- Code source Python modulaire.
- `requirements.txt`.
- `README.md` : installation, configuration et exemples.
- Dépôt Git avec commits réguliers et explicites.
- Notebook Jupyter d'évaluation.
- Tests unitaires et tests d'intégration.
- Analyse de sécurité du stockage.
- Rapport de 10 à 15 pages.
- Annexe UML : cas d'utilisation, quatre diagrammes de séquence et diagramme de classes.
- Démonstration de 15 minutes et préparation aux 10 minutes de questions.

---

**Principe directeur :** chaque partie doit livrer un module qui fonctionne seul, avec des tests et une interface documentée. L'intégration se prépare dès le premier jour grâce aux contrats définis dans la section 5.
