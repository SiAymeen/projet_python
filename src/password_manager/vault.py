"""Coffre local chiffré (fichier ``vault.bin``).

Format du fichier (voir ``docs/format_coffre.md``) ::

    en-tête (42 octets, authentifié comme AAD AES-GCM)
      magic "PMGR" | version | mémoire Argon2 | itérations | parallélisme
      | sel (16) | nonce (12)
    contenu chiffré AES-256-GCM || tag (16)

Le contenu clair est un document JSON UTF-8 ::

    {"version": 1, "cree_le": "...", "entrees": [...],
     "totp": {"actif": false, "secret": null}}
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import struct
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import entries as _entries
from .crypto import (
    PARAMETRES_DEFAUT,
    TAILLE_NONCE,
    TAILLE_SEL,
    TAILLE_TAG,
    ErreurDechiffrement,
    ParametresArgon2,
    chiffrer,
    dechiffrer,
    deriver_cle,
    generer_nonce,
    generer_sel,
)
from .entries import Entree

MAGIC = b"PMGR"
VERSION_FORMAT = 1
_ENTETE = struct.Struct(f">4sBIIB{TAILLE_SEL}s{TAILLE_NONCE}s")
TAILLE_ENTETE = _ENTETE.size  # 42 octets
LONGUEUR_MIN_MOT_DE_PASSE_MAITRE = 12
MESSAGE_ECHEC_AUTH = "Échec de l'authentification."

# Bornes acceptées à la lecture : un en-tête falsifié ne doit pas pouvoir
# imposer un coût Argon2 démesuré (déni de service) ni dérisoire.
_BORNES_MEMOIRE_KIO = (1024, 1024 * 1024)  # 1 Mio .. 1 Gio
_BORNES_ITERATIONS = (1, 20)
_BORNES_PARALLELISME = (1, 16)


class ErreurCoffre(Exception):
    """Erreur générique du coffre."""


class ErreurAuthentification(ErreurCoffre):
    """Mot de passe maître (ou second facteur) incorrect, ou contenu altéré.

    Le message est volontairement générique."""

    def __init__(self, message: str = MESSAGE_ECHEC_AUTH) -> None:
        super().__init__(message)


class ErreurFormatCoffre(ErreurCoffre):
    """Le fichier n'est pas un coffre valide (en-tête illisible, tronqué...)."""


class CoffreVerrouille(ErreurCoffre):
    """Opération impossible : le coffre n'est pas ouvert."""


@dataclass(frozen=True)
class EnteteCoffre:
    version: int
    parametres: ParametresArgon2
    sel: bytes
    nonce: bytes

    def vers_octets(self) -> bytes:
        p = self.parametres
        return _ENTETE.pack(
            MAGIC, self.version, p.memoire_kio, p.iterations, p.parallelisme,
            self.sel, self.nonce,
        )

    @classmethod
    def depuis_octets(cls, donnees: bytes) -> "EnteteCoffre":
        if len(donnees) < TAILLE_ENTETE:
            raise ErreurFormatCoffre("Fichier trop court pour être un coffre.")
        magic, version, memoire, iterations, para, sel, nonce = _ENTETE.unpack_from(donnees)
        if magic != MAGIC:
            raise ErreurFormatCoffre("Ce fichier n'est pas un coffre.")
        if version != VERSION_FORMAT:
            raise ErreurFormatCoffre(f"Version de format non prise en charge : {version}.")
        for valeur, (mini, maxi) in (
            (memoire, _BORNES_MEMOIRE_KIO),
            (iterations, _BORNES_ITERATIONS),
            (para, _BORNES_PARALLELISME),
        ):
            if not mini <= valeur <= maxi:
                raise ErreurFormatCoffre("Paramètres Argon2 hors limites.")
        if memoire < 8 * para:
            raise ErreurFormatCoffre("Paramètres Argon2 incohérents.")
        return cls(version, ParametresArgon2(memoire, iterations, para), sel, nonce)


def lire_entete(chemin: str | os.PathLike[str]) -> EnteteCoffre:
    """Lit l'en-tête d'un coffre sans le déchiffrer."""
    with open(chemin, "rb") as f:
        return EnteteCoffre.depuis_octets(f.read(TAILLE_ENTETE))


def _restreindre_droits(chemin: str | os.PathLike[str]) -> None:
    """Droits 600 (lecture/écriture propriétaire) quand le système le permet."""
    if os.name == "posix":
        os.chmod(chemin, 0o600)


def _maintenant() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Coffre:
    """Coffre de mots de passe chiffré.

    Utilisation ::

        coffre = Coffre("vault.bin")
        coffre.creer("mot de passe maître long")      # ou coffre.ouvrir(...)
        coffre.ajouter_entree(Entree("site", "moi", "secret"))
        coffre.verrouiller()

    La clé dérivée et les données déchiffrées ne restent en mémoire que tant
    que le coffre est ouvert. Le mot de passe maître n'est jamais conservé.
    """

    def __init__(
        self,
        chemin: str | os.PathLike[str] = "vault.bin",
        parametres: ParametresArgon2 = PARAMETRES_DEFAUT,
    ) -> None:
        self.chemin = Path(chemin)
        self._parametres = parametres  # utilisé à la création uniquement
        self._sel: bytes | None = None
        self._cle: bytes | None = None
        self._donnees: dict[str, Any] | None = None

    # ------------------------------------------------------------------ état
    @property
    def est_ouvert(self) -> bool:
        return self._cle is not None and self._donnees is not None

    @property
    def donnees(self) -> dict[str, Any]:
        """Contenu déchiffré (dictionnaire). Lève ``CoffreVerrouille``."""
        self._exiger_ouvert()
        assert self._donnees is not None
        return self._donnees

    @property
    def parametres(self) -> ParametresArgon2:
        return self._parametres

    @property
    def chemin_sauvegarde(self) -> Path:
        return self.chemin.with_name(self.chemin.name + ".bak")

    def _exiger_ouvert(self) -> None:
        if not self.est_ouvert:
            raise CoffreVerrouille("Le coffre est verrouillé.")

    def __repr__(self) -> str:
        etat = "ouvert" if self.est_ouvert else "verrouillé"
        return f"Coffre(chemin={str(self.chemin)!r}, {etat})"

    def __enter__(self) -> "Coffre":
        return self

    def __exit__(self, *exc: object) -> None:
        self.verrouiller()

    # ----------------------------------------------------------- opérations
    def creer(self, mot_de_passe_maitre: str) -> None:
        """Crée un nouveau coffre vide et le laisse ouvert."""
        if (
            not isinstance(mot_de_passe_maitre, str)
            or len(mot_de_passe_maitre) < LONGUEUR_MIN_MOT_DE_PASSE_MAITRE
        ):
            raise ValueError(
                "Le mot de passe maître doit contenir au moins "
                f"{LONGUEUR_MIN_MOT_DE_PASSE_MAITRE} caractères."
            )
        if self.chemin.exists():
            raise FileExistsError(f"Un coffre existe déjà : {self.chemin}")

        self._sel = generer_sel()
        self._cle = deriver_cle(mot_de_passe_maitre, self._sel, self._parametres)
        self._donnees = {
            "version": VERSION_FORMAT,
            "cree_le": _maintenant(),
            "entrees": [],
            "totp": {"actif": False, "secret": None},
        }
        try:
            self.sauvegarder()
        except BaseException:
            self.verrouiller()
            raise

    def ouvrir(self, mot_de_passe_maitre: str) -> None:
        """Lit l'en-tête, dérive la clé, déchiffre et authentifie le contenu.

        Lève ``ErreurAuthentification`` (message générique) si le mot de passe
        est faux ou si le fichier a été altéré, ``ErreurFormatCoffre`` si le
        fichier n'est pas un coffre, ``FileNotFoundError`` s'il n'existe pas.
        """
        self.verrouiller()
        brut = self.chemin.read_bytes()
        entete = EnteteCoffre.depuis_octets(brut)
        aad, contenu = brut[:TAILLE_ENTETE], brut[TAILLE_ENTETE:]
        if len(contenu) < TAILLE_TAG:
            raise ErreurFormatCoffre("Coffre tronqué.")

        cle = deriver_cle(mot_de_passe_maitre, entete.sel, entete.parametres)
        try:
            clair = dechiffrer(cle, entete.nonce, contenu, aad)
        except ErreurDechiffrement:
            raise ErreurAuthentification() from None

        try:
            donnees = json.loads(clair.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ErreurFormatCoffre("Contenu du coffre illisible.") from None
        if not isinstance(donnees, dict) or not isinstance(donnees.get("entrees"), list):
            raise ErreurFormatCoffre("Structure du coffre invalide.")
        donnees.setdefault("totp", {"actif": False, "secret": None})

        self._parametres = entete.parametres
        self._sel = entete.sel
        self._cle = cle
        self._donnees = donnees

    def sauvegarder(self) -> None:
        """Ré-chiffre le contenu avec un nonce neuf et l'écrit atomiquement.

        L'ancienne version du fichier est conservée dans ``vault.bin.bak``.
        """
        self._exiger_ouvert()
        assert self._cle is not None and self._sel is not None
        entete = EnteteCoffre(VERSION_FORMAT, self._parametres, self._sel, generer_nonce())
        aad = entete.vers_octets()
        clair = json.dumps(self._donnees, ensure_ascii=False, separators=(",", ":"))
        _, contenu = chiffrer(self._cle, clair.encode("utf-8"), aad, nonce=entete.nonce)
        self._ecrire_atomiquement(aad + contenu)

    def verrouiller(self) -> None:
        """Oublie la clé et les données déchiffrées.

        Limite connue : en Python, ``bytes`` et ``str`` sont immuables, on ne
        peut donc pas garantir l'effacement physique de la mémoire ; on
        supprime seulement toutes les références.
        """
        self._cle = None
        self._donnees = None

    def _ecrire_atomiquement(self, octets: bytes) -> None:
        dossier = self.chemin.parent
        dossier.mkdir(parents=True, exist_ok=True)
        fd, temporaire = tempfile.mkstemp(
            prefix=f".{self.chemin.name}.", suffix=".tmp", dir=dossier
        )
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(octets)
                f.flush()
                os.fsync(f.fileno())
            _restreindre_droits(temporaire)
            if self.chemin.exists():
                shutil.copy2(self.chemin, self.chemin_sauvegarde)
                _restreindre_droits(self.chemin_sauvegarde)
            os.replace(temporaire, self.chemin)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporaire)
            raise
        _restreindre_droits(self.chemin)

    # ------------------------------------------- raccourcis vers les entrées
    def ajouter_entree(self, entree: Entree) -> Entree:
        return _entries.ajouter_entree(self, entree)

    def obtenir_entree(self, entree_id: str) -> Entree:
        return _entries.obtenir_entree(self, entree_id)

    def lister_entrees(self) -> list[Entree]:
        return _entries.lister_entrees(self)

    def modifier_entree(self, entree_id: str, nouvelles_donnees: dict[str, str]) -> Entree:
        return _entries.modifier_entree(self, entree_id, nouvelles_donnees)

    def supprimer_entree(self, entree_id: str) -> None:
        _entries.supprimer_entree(self, entree_id)

    def rechercher_entrees(self, terme: str) -> list[Entree]:
        return _entries.rechercher_entrees(self, terme)
