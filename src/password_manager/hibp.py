"""Vérification des fuites via l'API Pwned Passwords (k-anonymat).

Seuls les 5 premiers caractères hexadécimaux du SHA-1 du mot de passe sont
envoyés au service. Le mot de passe et son hachage complet ne quittent
jamais la machine : la comparaison du suffixe est faite localement.

Format de retour de ``verifier_fuite`` ::

    {"statut": "ok", "apparitions": 3861493, "compromis": True,  "message": "..."}
    {"statut": "ok", "apparitions": 0,       "compromis": False, "message": "..."}
    {"statut": "indisponible", "apparitions": None, "compromis": None, "message": "..."}

« aucune apparition » (statut ok, 0) est distinct de « vérification
indisponible » (réseau en panne, délai dépassé, mode hors ligne).
"""

from __future__ import annotations

import hashlib
from typing import Any

import requests

URL_API = "https://api.pwnedpasswords.com/range/"
DELAI_DEFAUT = 5.0  # secondes
STATUT_OK = "ok"
STATUT_INDISPONIBLE = "indisponible"
_ENTETES = {
    # Le service ajoute des suffixes factices : la taille de la réponse ne
    # trahit plus le préfixe demandé.
    "Add-Padding": "true",
    "User-Agent": "gestionnaire-mdp-pedagogique",
}


def calculer_sha1(mot_de_passe: str) -> str:
    """SHA-1 (hexadécimal, majuscules) du mot de passe encodé en UTF-8."""
    return hashlib.sha1(mot_de_passe.encode("utf-8")).hexdigest().upper()


def decouper_hash(mot_de_passe: str) -> tuple[str, str]:
    """Retourne ``(préfixe de 5 caractères, suffixe de 35 caractères)``."""
    empreinte = calculer_sha1(mot_de_passe)
    return empreinte[:5], empreinte[5:]


def compter_apparitions(reponse: str, suffixe: str) -> int:
    """Cherche ``suffixe`` dans la réponse (lignes ``SUFFIXE:NOMBRE``).

    Les lignes de remplissage ont un nombre égal à 0 et sont donc neutres.
    Lève ``ValueError`` si la réponse est mal formée.
    """
    suffixe = suffixe.upper()
    for ligne in reponse.splitlines():
        ligne = ligne.strip()
        if not ligne:
            continue
        candidat, separateur, nombre = ligne.partition(":")
        if not separateur:
            raise ValueError("Réponse HIBP mal formée.")
        if candidat.upper() == suffixe:
            return int(nombre)
    return 0


def _indisponible(message: str) -> dict[str, Any]:
    return {
        "statut": STATUT_INDISPONIBLE,
        "apparitions": None,
        "compromis": None,
        "message": message,
    }


def verifier_fuite(
    mot_de_passe: str,
    *,
    hors_ligne: bool = False,
    delai: float = DELAI_DEFAUT,
    session: Any = None,
) -> dict[str, Any]:
    """Retourne le statut et le nombre d'apparitions du mot de passe dans les
    fuites connues.

    ``session`` permet d'injecter une ``requests.Session`` (ou un objet
    simulé exposant ``get``) ; ``hors_ligne=True`` n'effectue aucun appel.
    """
    if not isinstance(mot_de_passe, str) or not mot_de_passe:
        raise ValueError("Le mot de passe à vérifier doit être une chaîne non vide.")
    if hors_ligne:
        return _indisponible("Mode hors ligne : vérification non effectuée.")

    prefixe, suffixe = decouper_hash(mot_de_passe)
    client = session if session is not None else requests
    try:
        reponse = client.get(URL_API + prefixe, headers=_ENTETES, timeout=delai)
        reponse.raise_for_status()
        apparitions = compter_apparitions(reponse.text, suffixe)
    except requests.Timeout:
        return _indisponible("Délai d'attente dépassé : vérification indisponible.")
    except requests.RequestException:
        return _indisponible("Service injoignable : vérification indisponible.")
    except ValueError:
        return _indisponible("Réponse du service invalide : vérification indisponible.")

    if apparitions:
        message = f"Mot de passe présent {apparitions} fois dans des fuites connues."
    else:
        message = "Aucune apparition trouvée dans les fuites connues."
    return {
        "statut": STATUT_OK,
        "apparitions": apparitions,
        "compromis": apparitions > 0,
        "message": message,
    }
