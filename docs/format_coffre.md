# Format du fichier coffre `vault.bin` — version 1

Le coffre est un fichier binaire unique composé d'un **en-tête en clair de 42 octets**, suivi du **contenu chiffré AES-256-GCM** et de son **tag d'authentification**.

```text
+-------------------------- en-tête : 42 octets (AAD) --------------------------+
| magic | version | mémoire Argon2 | itérations | parallélisme |  sel  |  nonce  |
|  4 o  |   1 o   |   4 o (u32)    |  4 o (u32) |   1 o (u8)   | 16 o  |  12 o   |
+-------------------------------------------------------------------------------+
| contenu chiffré (taille variable)                                | tag (16 o) |
+-------------------------------------------------------------------------------+
```

Les entiers sont codés en **gros-boutiste** (`struct` : `>4sBIIB16s12s`).

| Décalage | Taille | Champ | Valeur / rôle |
|---:|---:|---|---|
| 0 | 4 | `magic` | `PMGR` (`50 4D 47 52`) : identifie un coffre |
| 4 | 1 | `version` | `1` : version du format |
| 5 | 4 | `memoire_kio` | coût mémoire Argon2id en Kio (défaut 65 536 = 64 Mo) |
| 9 | 4 | `iterations` | coût en temps Argon2id (défaut 3) |
| 13 | 1 | `parallelisme` | nombre de fils Argon2id (défaut 4) |
| 14 | 16 | `sel` | sel aléatoire (`os.urandom`), fixé à la création |
| 30 | 12 | `nonce` | nonce AES-GCM de 96 bits, **neuf à chaque sauvegarde** |
| 42 | n | contenu | JSON chiffré |
| 42+n | 16 | tag | tag GCM (128 bits) |

## Principes de sécurité

- **Clé** : `Argon2id(mot de passe maître NFC/UTF-8, sel, paramètres de l'en-tête)` → 32 octets (AES-256). Ni le mot de passe maître ni la clé ne sont écrits sur le disque.
- **En-tête authentifié** : les 42 octets de l'en-tête sont passés comme *données associées* (AAD) à AES-GCM. Modifier un seul bit (version, paramètres, sel ou nonce) fait échouer le déchiffrement.
- **Lecture avant déchiffrement** : l'en-tête étant en clair, on peut lire le sel et les paramètres pour dériver la clé (`vault.lire_entete`).
- **Bornes à la lecture** : mémoire entre 1 Mio et 1 Gio, itérations entre 1 et 20, parallélisme entre 1 et 16. Un en-tête falsifié ne peut donc pas imposer un calcul démesuré.
- **Nonce** : tiré aléatoirement à chaque `sauvegarder()`. Avec des nonces aléatoires de 96 bits, la marge de sécurité reste confortable jusqu'à environ 2³² sauvegardes avec la même clé, ce qui dépasse très largement l'usage d'un coffre personnel.
- **Écriture atomique** : fichier temporaire dans le même dossier → `fsync` → copie de l'ancien fichier vers `vault.bin.bak` → `os.replace`. En cas d'échec, l'ancien coffre reste intact.
- **Droits** : `600` sur `vault.bin` et `vault.bin.bak` sous Linux/macOS. Sous Windows, le fichier hérite des ACL du dossier utilisateur.
- **Erreurs** : un mot de passe faux et un contenu altéré lèvent la même `ErreurAuthentification` (« Échec de l'authentification. »). Un fichier qui n'est pas un coffre lève `ErreurFormatCoffre`.

## Contenu clair (avant chiffrement)

JSON UTF-8 compact :

```json
{
  "version": 1,
  "cree_le": "2026-12-14T10:00:00+00:00",
  "entrees": [
    {
      "id": "3f1c2b9e-8a7d-4c6e-9b0a-1d2e3f4a5b6c",
      "site": "exemple.com",
      "identifiant": "utilisateur_fictif",
      "mot_de_passe": "secret_fictif",
      "url": "https://exemple.com",
      "notes": "",
      "cree_le": "2026-12-14T10:05:00+00:00",
      "modifie_le": "2026-12-14T10:05:00+00:00"
    }
  ],
  "totp": { "actif": true, "secret": "BASE32FICTIFBASE32FICTIFBASE32FI" }
}
```

Le secret TOTP est stocké **uniquement** dans ce contenu chiffré.

## Exemple fictif d'en-tête

Paramètres par défaut, sel `a1b2…8f90` et nonce `0badc0ffee0123456789abcd` (valeurs inventées) :

```text
50 4d 47 52                                      magic "PMGR"
01                                               version 1
00 01 00 00                                      mémoire = 65536 Kio (64 Mo)
00 00 00 03                                      itérations = 3
04                                               parallélisme = 4
a1 b2 c3 d4 e5 f6 07 18 29 3a 4b 5c 6d 7e 8f 90  sel (16 o)
0b ad c0 ff ee 01 23 45 67 89 ab cd              nonce (12 o)
…                                                contenu chiffré + tag (16 o)
```

## Évolution du format

Toute modification incompatible incrémente `version`. Un lecteur refuse une version qu'il ne connaît pas (`ErreurFormatCoffre`).
