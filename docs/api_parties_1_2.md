# API des parties 1 et 2 — à destination des parties 3 et 4

Installation pour le développement :

```bash
python -m pip install -r requirements.txt
python -m pytest            # tests (pythonpath=src configuré dans pyproject.toml)
```

---

## Partie 1 — Coffre et entrées

### `password_manager.vault.Coffre`

```python
from password_manager.vault import Coffre, ErreurAuthentification, ErreurFormatCoffre
from password_manager.entries import Entree

coffre = Coffre("vault.bin")             # Coffre(chemin, parametres=PARAMETRES_DEFAUT)
coffre.creer("mot de passe maître long") # ≥ 12 caractères, refuse d'écraser un coffre existant
coffre.verrouiller()

coffre.ouvrir("mot de passe maître long")
coffre.est_ouvert        # True
coffre.donnees           # dict déchiffré (lève CoffreVerrouille si verrouillé)
coffre.sauvegarder()     # nouveau nonce, écriture atomique, copie .bak
coffre.verrouiller()     # oublie la clé et les données

with Coffre("vault.bin") as c:   # verrouillé automatiquement à la sortie
    c.ouvrir("...")
```

| Méthode | Effet | Exceptions |
|---|---|---|
| `creer(mdp)` | crée un coffre vide et le laisse ouvert | `ValueError` (mdp < 12), `FileExistsError` |
| `ouvrir(mdp)` | lit l'en-tête, dérive la clé, déchiffre | `ErreurAuthentification`, `ErreurFormatCoffre`, `FileNotFoundError` |
| `sauvegarder()` | ré-chiffre et écrit | `CoffreVerrouille`, `OSError` |
| `verrouiller()` | efface les références à la clé et aux données | — |

Toutes les exceptions héritent de `ErreurCoffre`.

### Entrées — `password_manager.entries`

```python
e = coffre.ajouter_entree(Entree("exemple.com", "utilisateur_fictif", "secret_fictif",
                                 url="https://exemple.com", notes=""))
coffre.obtenir_entree(e.id)                       # copie de l'entrée
coffre.lister_entrees()                           # triées par site
coffre.modifier_entree(e.id, {"mot_de_passe": "nouveau"})
coffre.rechercher_entrees("exemple")              # site, identifiant, url, notes (jamais le mdp)
coffre.supprimer_entree(e.id)                     # lève EntreeIntrouvable si absent
```

Les mêmes opérations existent en fonctions libres : `ajouter_entree(coffre, entree)`, `obtenir_entree(coffre, id)`, `modifier_entree(coffre, id, dict)`, `supprimer_entree(coffre, id)`, `rechercher_entrees(coffre, terme)`, `lister_entrees(coffre)`. Toute modification déclenche `coffre.sauvegarder()`.

`Entree` est une `dataclass` : `site`, `identifiant`, `mot_de_passe`, `url`, `notes`, `id` (UUID4 stable), `cree_le`, `modifie_le`. `repr()` masque le mot de passe. `vers_dict()` et `Entree.depuis_dict()` utilisent le format commun de la section 5 du plan.

---

## Partie 2 — TOTP, générateur, HIBP

### TOTP — `password_manager.totp`

```python
from password_manager.totp import (generer_secret_totp, generer_uri_totp,
                                   generer_qr_code, qr_code_texte, verifier_code_totp)

secret = generer_secret_totp()                    # base32, 160 bits
uri = generer_uri_totp(secret, "alice")           # otpauth://totp/GestionnaireMDP:alice?...
print(qr_code_texte(uri))                         # QR dans le terminal (recommandé)
generer_qr_code(uri, "qr.png")                    # ou PNG — contient le secret, à supprimer ensuite
verifier_code_totp(secret, "123 456")             # bool, tolérance ±30 s
```

### Activation et ouverture à deux facteurs — `password_manager.authentification`

```python
from password_manager.authentification import (preparer_activation_totp, activer_totp,
                                               desactiver_totp, totp_actif, ServiceOuverture)

# Activation (coffre ouvert)
secret, uri = preparer_activation_totp("alice")   # rien n'est encore enregistré
print(qr_code_texte(uri))
if activer_totp(coffre, secret, input("Premier code : ")):   # stocké chiffré seulement si valide
    ...

# Ouverture : demander le mot de passe ET le code avant l'appel
service = ServiceOuverture(Coffre("vault.bin"))   # seuil=3, delai_base=1 s, delai_max=60 s
try:
    coffre = service.ouvrir(mdp, code)
except ErreurAuthentification as e:
    print(e)                                      # « Échec de l'authentification. » dans tous les cas
```

Après 3 échecs consécutifs, chaque tentative est précédée d'un délai de 1 s, puis 2 s, 4 s… (plafond 60 s). Un succès remet le compteur à zéro. Le compteur vit en mémoire : il protège une session interactive (CLI), pas le fichier contre une attaque hors ligne. Contre cette attaque, c'est le coût d'Argon2id qui protège.

### Générateur — `password_manager.generator`

```python
from password_manager.generator import generer_mot_de_passe, generer_phrase_de_passe

generer_mot_de_passe(20)                                       # 4 classes, ≥ 1 caractère par classe
generer_mot_de_passe(16, symboles=False, exclure_ambigus=True) # sans Il1O0o|
generer_phrase_de_passe(7)                                     # « lanterne-castor-vif-... »
generer_phrase_de_passe(6, separateur=" ", liste_mots=ma_liste)
```

- Longueur de 8 à 64 caractères (`ValueError` sinon). Aucune classe sélectionnée : `ValueError`. Longueur non entière : `TypeError`.
- Phrases de passe : de 4 à 20 mots. La liste française fournie compte 1 066 mots (environ 10 bits par mot). `charger_liste_mots(chemin)` accepte une liste Diceware officielle, avec ou sans numéros.
- `entropie_mot_de_passe(...)` et `entropie_phrase_de_passe(n)` donnent une entropie en bits, utile pour l'affichage.
- Tous les tirages passent par `secrets`, y compris le mélange de Fisher-Yates via `secrets.randbelow`.

### HIBP — `password_manager.hibp`

```python
from password_manager.hibp import verifier_fuite

verifier_fuite("password")
# {"statut": "ok", "apparitions": 3861493, "compromis": True,  "message": "..."}
verifier_fuite("mot de passe inédit")
# {"statut": "ok", "apparitions": 0,       "compromis": False, "message": "..."}
verifier_fuite("x", hors_ligne=True)      # ou panne réseau / délai dépassé / réponse invalide
# {"statut": "indisponible", "apparitions": None, "compromis": None, "message": "..."}
```

Paramètres : `hors_ligne=False`, `delai=5.0` secondes, `session=None` (pour injecter une `requests.Session` ou un objet simulé dans les tests).
Seuls les 5 premiers caractères du SHA-1 sont envoyés, en HTTPS, avec l'en-tête `Add-Padding: true`. La comparaison du suffixe se fait localement.
