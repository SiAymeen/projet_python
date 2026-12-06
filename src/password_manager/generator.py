"""Générateur de mots de passe et de phrases de passe.

Tout tirage aléatoire passe par le module standard ``secrets`` (CSPRNG du
système). Le module ``random`` n'est jamais utilisé.
"""

from __future__ import annotations

import math
import os
import secrets
import string
from functools import lru_cache
from importlib import resources
from typing import Sequence

LONGUEUR_MIN = 8
LONGUEUR_MAX = 64
MOTS_MIN = 4
MOTS_MAX = 20
MOTS_DEFAUT = 7

MINUSCULES = string.ascii_lowercase
MAJUSCULES = string.ascii_uppercase
CHIFFRES = string.digits
# Ni espace, ni guillemets, ni antislash : évite les soucis de saisie/échappement.
SYMBOLES = "!#$%&()*+,-./:;<=>?@[]^_{}~"
AMBIGUS = frozenset("Il1O0o|")


def _melanger(elements: list[str]) -> None:
    """Mélange de Fisher-Yates en place, avec ``secrets.randbelow``."""
    for i in range(len(elements) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        elements[i], elements[j] = elements[j], elements[i]


def _classes_choisies(
    minuscules: bool, majuscules: bool, chiffres: bool, symboles: bool, exclure_ambigus: bool
) -> list[str]:
    classes = [
        alphabet
        for actif, alphabet in (
            (minuscules, MINUSCULES),
            (majuscules, MAJUSCULES),
            (chiffres, CHIFFRES),
            (symboles, SYMBOLES),
        )
        if actif
    ]
    if exclure_ambigus:
        classes = ["".join(c for c in alphabet if c not in AMBIGUS) for alphabet in classes]
    return classes


def generer_mot_de_passe(
    longueur: int,
    minuscules: bool = True,
    majuscules: bool = True,
    chiffres: bool = True,
    symboles: bool = True,
    exclure_ambigus: bool = False,
) -> str:
    """Génère un mot de passe aléatoire.

    Le résultat contient au moins un caractère de chaque classe choisie.
    Lève ``ValueError`` si la longueur sort de [8, 64] ou si aucune classe
    n'est sélectionnée.
    """
    if isinstance(longueur, bool) or not isinstance(longueur, int):
        raise TypeError("La longueur doit être un entier.")
    if not LONGUEUR_MIN <= longueur <= LONGUEUR_MAX:
        raise ValueError(f"La longueur doit être comprise entre {LONGUEUR_MIN} et {LONGUEUR_MAX}.")
    classes = _classes_choisies(minuscules, majuscules, chiffres, symboles, exclure_ambigus)
    if not classes:
        raise ValueError("Sélectionnez au moins une classe de caractères.")
    if longueur < len(classes):  # impossible avec LONGUEUR_MIN = 8, gardé par sûreté
        raise ValueError("Longueur insuffisante pour couvrir toutes les classes choisies.")

    alphabet = "".join(classes)
    caracteres = [secrets.choice(c) for c in classes]
    caracteres += [secrets.choice(alphabet) for _ in range(longueur - len(classes))]
    _melanger(caracteres)
    return "".join(caracteres)


def entropie_mot_de_passe(
    longueur: int,
    minuscules: bool = True,
    majuscules: bool = True,
    chiffres: bool = True,
    symboles: bool = True,
    exclure_ambigus: bool = False,
) -> float:
    """Entropie approximative (bits) d'un mot de passe généré avec ces options."""
    taille = len("".join(
        _classes_choisies(minuscules, majuscules, chiffres, symboles, exclure_ambigus)
    ))
    return longueur * math.log2(taille) if taille else 0.0


@lru_cache(maxsize=4)
def charger_liste_mots(chemin: str | os.PathLike[str] | None = None) -> tuple[str, ...]:
    """Charge une liste de mots (un mot par ligne, doublons ignorés).

    Par défaut : la liste française fournie avec le paquet
    (``data/mots_diceware_fr.txt``). Une liste Diceware plus grande (ex. EFF,
    7776 mots) peut être passée via ``chemin``.
    """
    if chemin is None:
        texte = resources.files(__package__).joinpath("data/mots_diceware_fr.txt").read_text(
            encoding="utf-8"
        )
    else:
        with open(chemin, encoding="utf-8") as f:
            texte = f.read()
    # Les listes Diceware officielles préfixent chaque mot par « 11111 » : on garde le dernier champ.
    mots = {ligne.split()[-1] for ligne in texte.splitlines() if ligne.strip()}
    if len(mots) < 2:
        raise ValueError("Liste de mots trop courte.")
    return tuple(sorted(mots))


def generer_phrase_de_passe(
    nombre_mots: int = MOTS_DEFAUT,
    separateur: str = "-",
    liste_mots: Sequence[str] | None = None,
) -> str:
    """Génère une phrase de passe de type Diceware (mots tirés via ``secrets``).

    Avec la liste par défaut (~1000 mots), chaque mot apporte environ 10 bits
    d'entropie : 7 mots ≈ 70 bits.
    """
    if isinstance(nombre_mots, bool) or not isinstance(nombre_mots, int):
        raise TypeError("Le nombre de mots doit être un entier.")
    if not MOTS_MIN <= nombre_mots <= MOTS_MAX:
        raise ValueError(f"Le nombre de mots doit être compris entre {MOTS_MIN} et {MOTS_MAX}.")
    mots = charger_liste_mots() if liste_mots is None else liste_mots
    if len(mots) < 2:
        raise ValueError("Liste de mots trop courte.")
    return separateur.join(secrets.choice(mots) for _ in range(nombre_mots))


def entropie_phrase_de_passe(nombre_mots: int, taille_liste: int | None = None) -> float:
    """Entropie (bits) d'une phrase de ``nombre_mots`` mots."""
    taille = len(charger_liste_mots()) if taille_liste is None else taille_liste
    return nombre_mots * math.log2(taille)
