"""Gestion des entrées du coffre.

Les entrées vivent uniquement dans les données déchiffrées du coffre
(``coffre.donnees["entrees"]``) ; chaque opération qui modifie une entrée
appelle ``coffre.sauvegarder()``, ce qui ré-chiffre tout le contenu.
Aucune entrée n'est jamais écrite en clair dans un fichier séparé.

Les fonctions acceptent tout objet exposant ``donnees`` (dict) et
``sauvegarder()`` ; en pratique, une instance ouverte de ``Coffre``.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

CHAMPS_MODIFIABLES = frozenset({"site", "identifiant", "mot_de_passe", "url", "notes"})


class EntreeIntrouvable(KeyError):
    """Aucune entrée ne porte l'identifiant demandé."""


class _CoffreOuvert(Protocol):
    @property
    def donnees(self) -> dict[str, Any]: ...

    def sauvegarder(self) -> None: ...


def _maintenant() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Entree:
    """Une entrée du coffre.

    ``id`` est un identifiant stable (UUID4) attribué à la création et
    jamais modifié.
    """

    site: str
    identifiant: str
    mot_de_passe: str
    url: str = ""
    notes: str = ""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    cree_le: str = field(default_factory=_maintenant)
    modifie_le: str = field(default_factory=_maintenant)

    def __post_init__(self) -> None:
        for nom in CHAMPS_MODIFIABLES:
            if not isinstance(getattr(self, nom), str):
                raise TypeError(f"Le champ « {nom} » doit être une chaîne.")
        if not self.site.strip():
            raise ValueError("Le champ « site » est obligatoire.")

    def __repr__(self) -> str:  # ne jamais exposer le mot de passe
        return (
            f"Entree(id={self.id!r}, site={self.site!r}, "
            f"identifiant={self.identifiant!r}, mot_de_passe='********')"
        )

    def vers_dict(self) -> dict[str, str]:
        return asdict(self)

    @classmethod
    def depuis_dict(cls, donnees: dict[str, Any]) -> "Entree":
        connus = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in donnees.items() if k in connus})


def _liste(coffre: _CoffreOuvert) -> list[dict[str, Any]]:
    return coffre.donnees.setdefault("entrees", [])


def _index(coffre: _CoffreOuvert, entree_id: str) -> int:
    for i, brut in enumerate(_liste(coffre)):
        if brut.get("id") == entree_id:
            return i
    raise EntreeIntrouvable(entree_id)


def ajouter_entree(coffre: _CoffreOuvert, entree: Entree) -> Entree:
    """Ajoute une entrée et persiste le coffre. Retourne l'entrée ajoutée."""
    if not isinstance(entree, Entree):
        raise TypeError("ajouter_entree attend une instance d'Entree.")
    if any(b.get("id") == entree.id for b in _liste(coffre)):
        raise ValueError(f"Une entrée porte déjà l'identifiant {entree.id}.")
    _liste(coffre).append(entree.vers_dict())
    coffre.sauvegarder()
    return entree


def obtenir_entree(coffre: _CoffreOuvert, entree_id: str) -> Entree:
    """Retourne une copie de l'entrée ``entree_id``."""
    return Entree.depuis_dict(_liste(coffre)[_index(coffre, entree_id)])


def lister_entrees(coffre: _CoffreOuvert) -> list[Entree]:
    """Retourne toutes les entrées, triées par site puis identifiant."""
    entrees = [Entree.depuis_dict(b) for b in _liste(coffre)]
    return sorted(entrees, key=lambda e: (e.site.lower(), e.identifiant.lower()))


def modifier_entree(
    coffre: _CoffreOuvert, entree_id: str, nouvelles_donnees: dict[str, str]
) -> Entree:
    """Met à jour les champs fournis (site, identifiant, mot_de_passe, url,
    notes), met à jour ``modifie_le`` et persiste le coffre."""
    inconnus = set(nouvelles_donnees) - CHAMPS_MODIFIABLES
    if inconnus:
        raise ValueError(f"Champs non modifiables : {', '.join(sorted(inconnus))}.")
    i = _index(coffre, entree_id)
    fusion = {**_liste(coffre)[i], **nouvelles_donnees, "modifie_le": _maintenant()}
    entree = Entree.depuis_dict(fusion)  # revalide les champs
    _liste(coffre)[i] = entree.vers_dict()
    coffre.sauvegarder()
    return entree


def supprimer_entree(coffre: _CoffreOuvert, entree_id: str) -> None:
    """Supprime l'entrée ``entree_id`` et persiste le coffre."""
    del _liste(coffre)[_index(coffre, entree_id)]
    coffre.sauvegarder()


def rechercher_entrees(coffre: _CoffreOuvert, terme: str) -> list[Entree]:
    """Recherche insensible à la casse dans le site, l'identifiant, l'URL et
    les notes. Le mot de passe n'est jamais utilisé comme critère."""
    terme = terme.strip().lower()
    if not terme:
        return lister_entrees(coffre)
    return [
        e
        for e in lister_entrees(coffre)
        if any(terme in v.lower() for v in (e.site, e.identifiant, e.url, e.notes))
    ]
