"""Primitives cryptographiques du coffre : Argon2id et AES-256-GCM.

Aucune primitive n'est réimplémentée : la dérivation repose sur
``argon2-cffi`` et le chiffrement authentifié sur ``cryptography``.
"""

from __future__ import annotations

import os
import unicodedata
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TAILLE_CLE = 32  # 256 bits -> AES-256
TAILLE_SEL = 16  # 128 bits
TAILLE_NONCE = 12  # 96 bits, taille recommandée pour GCM
TAILLE_TAG = 16  # tag d'authentification GCM (128 bits)


@dataclass(frozen=True)
class ParametresArgon2:
    """Paramètres de coût d'Argon2id.

    Valeurs par défaut issues du cahier des charges :
    64 Mo de mémoire, 3 itérations, 4 fils.
    """

    memoire_kio: int = 64 * 1024
    iterations: int = 3
    parallelisme: int = 4


PARAMETRES_DEFAUT = ParametresArgon2()


class ErreurDechiffrement(Exception):
    """Le contenu ou les données associées ne sont pas authentiques
    (mauvaise clé, octet modifié, en-tête altéré...)."""


def generer_sel() -> bytes:
    """Retourne un sel aléatoire de 128 bits (CSPRNG du système)."""
    return os.urandom(TAILLE_SEL)


def generer_nonce() -> bytes:
    """Retourne un nonce aléatoire de 96 bits pour AES-GCM."""
    return os.urandom(TAILLE_NONCE)


def deriver_cle(
    mot_de_passe_maitre: str,
    sel: bytes,
    parametres: ParametresArgon2 = PARAMETRES_DEFAUT,
) -> bytes:
    """Dérive une clé AES-256 (32 octets) à partir du mot de passe maître.

    Le mot de passe est normalisé en Unicode NFC puis encodé en UTF-8, afin
    qu'un même mot de passe saisi sur deux systèmes donne la même clé.
    """
    if not isinstance(mot_de_passe_maitre, str) or not mot_de_passe_maitre:
        raise ValueError("Le mot de passe maître doit être une chaîne non vide.")
    if not isinstance(sel, (bytes, bytearray)) or len(sel) < TAILLE_SEL:
        raise ValueError(f"Le sel doit faire au moins {TAILLE_SEL} octets.")

    secret = unicodedata.normalize("NFC", mot_de_passe_maitre).encode("utf-8")
    return hash_secret_raw(
        secret=secret,
        salt=bytes(sel),
        time_cost=parametres.iterations,
        memory_cost=parametres.memoire_kio,
        parallelism=parametres.parallelisme,
        hash_len=TAILLE_CLE,
        type=Type.ID,
    )


def _verifier_cle(cle: bytes) -> None:
    if not isinstance(cle, (bytes, bytearray)) or len(cle) != TAILLE_CLE:
        raise ValueError(f"La clé doit faire exactement {TAILLE_CLE} octets.")


def chiffrer(
    cle: bytes,
    donnees: bytes,
    aad: bytes,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Chiffre ``donnees`` avec AES-256-GCM.

    ``aad`` (données associées) est authentifié mais non chiffré : on y
    place l'en-tête du coffre. Si ``nonce`` n'est pas fourni, un nonce neuf
    de 96 bits est tiré. Un même nonce ne doit jamais être réutilisé avec
    la même clé.

    Retourne ``(nonce, contenu)`` où ``contenu`` = texte chiffré || tag (16 o).
    """
    _verifier_cle(cle)
    if nonce is None:
        nonce = generer_nonce()
    if len(nonce) != TAILLE_NONCE:
        raise ValueError(f"Le nonce doit faire {TAILLE_NONCE} octets.")
    contenu = AESGCM(bytes(cle)).encrypt(nonce, donnees, aad)
    return nonce, contenu


def dechiffrer(cle: bytes, nonce: bytes, contenu: bytes, aad: bytes) -> bytes:
    """Déchiffre et authentifie ``contenu`` (texte chiffré || tag).

    Lève ``ErreurDechiffrement`` si la clé est mauvaise ou si le contenu, le
    nonce ou les données associées ont été modifiés.
    """
    _verifier_cle(cle)
    if len(nonce) != TAILLE_NONCE:
        raise ValueError(f"Le nonce doit faire {TAILLE_NONCE} octets.")
    try:
        return AESGCM(bytes(cle)).decrypt(nonce, contenu, aad)
    except InvalidTag:
        raise ErreurDechiffrement("Échec de l'authentification du contenu.") from None
