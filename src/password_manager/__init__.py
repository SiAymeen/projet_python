"""Gestionnaire de mots de passe local — projet pédagogique de cybersécurité.

Partie 1 : coffre chiffré (``crypto``, ``vault``, ``entries``).
Partie 2 : TOTP, générateur et vérification HIBP
(``totp``, ``authentification``, ``generator``, ``hibp``).
"""

from .entries import Entree, EntreeIntrouvable
from .vault import (
    Coffre,
    CoffreVerrouille,
    ErreurAuthentification,
    ErreurCoffre,
    ErreurFormatCoffre,
)

__all__ = [
    "Coffre",
    "CoffreVerrouille",
    "Entree",
    "EntreeIntrouvable",
    "ErreurAuthentification",
    "ErreurCoffre",
    "ErreurFormatCoffre",
]

__version__ = "0.2.0"
