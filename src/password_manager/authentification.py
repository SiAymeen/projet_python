"""Ouverture du coffre à deux facteurs et activation du TOTP.

Séquence d'ouverture (diagramme UML) :

1. lire l'en-tête ;
2. dériver la clé avec Argon2id ;
3. déchiffrer et authentifier le contenu ;
4. récupérer le secret TOTP depuis le contenu déchiffré ;
5. vérifier le code saisi (tolérance de 30 s) ;
6. autoriser l'accès seulement après validation.

Les étapes 1 à 3 sont réalisées par ``Coffre.ouvrir`` ; ce module ajoute les
étapes 4 à 6, le message d'erreur générique et le délai croissant.
L'interface (CLI) doit demander le mot de passe ET le code avant d'appeler
``ServiceOuverture.ouvrir`` : demander le code seulement après un mot de
passe correct révélerait quel facteur est faux.
"""

from __future__ import annotations

import time
from typing import Callable

from .totp import generer_secret_totp, generer_uri_totp, verifier_code_totp
from .vault import Coffre, ErreurAuthentification


def totp_actif(coffre: Coffre) -> bool:
    totp = coffre.donnees.get("totp") or {}
    return bool(totp.get("actif") and totp.get("secret"))


def preparer_activation_totp(nom_compte: str) -> tuple[str, str]:
    """Étapes 1-2 de l'activation : retourne ``(secret, uri)``.

    Le secret n'est PAS encore enregistré : il ne le sera qu'après
    validation d'un premier code par ``activer_totp``. L'URI sert à produire
    le QR code (``totp.generer_qr_code`` ou ``totp.qr_code_texte``).
    """
    secret = generer_secret_totp()
    return secret, generer_uri_totp(secret, nom_compte)


def activer_totp(coffre: Coffre, secret: str, premier_code: str) -> bool:
    """Active le TOTP si ``premier_code`` est valide pour ``secret``.

    Le secret est alors stocké dans le contenu chiffré du coffre, qui est
    sauvegardé. Retourne ``False`` (rien n'est modifié) si le code est faux.
    """
    if not verifier_code_totp(secret, premier_code):
        return False
    coffre.donnees["totp"] = {"actif": True, "secret": secret}
    coffre.sauvegarder()
    return True


def desactiver_totp(coffre: Coffre, code: str) -> bool:
    """Désactive le TOTP ; exige un code valide pour éviter qu'une session
    laissée ouverte suffise à retirer le second facteur."""
    if not totp_actif(coffre):
        return True
    if not verifier_code_totp(coffre.donnees["totp"]["secret"], code):
        return False
    coffre.donnees["totp"] = {"actif": False, "secret": None}
    coffre.sauvegarder()
    return True


class ServiceOuverture:
    """Ouvre un coffre avec mot de passe maître + code TOTP.

    Après ``seuil`` échecs consécutifs, chaque nouvelle tentative est
    précédée d'un délai qui double (1 s, 2 s, 4 s... plafonné à
    ``delai_max``). Le compteur est remis à zéro après un succès.
    Mauvais mot de passe, mauvais code ou fichier altéré produisent tous la
    même exception ``ErreurAuthentification`` au message générique.
    """

    def __init__(
        self,
        coffre: Coffre,
        seuil: int = 3,
        delai_base: float = 1.0,
        delai_max: float = 60.0,
        attendre: Callable[[float], None] = time.sleep,
    ) -> None:
        self.coffre = coffre
        self.seuil = seuil
        self.delai_base = delai_base
        self.delai_max = delai_max
        self._attendre = attendre
        self.echecs = 0

    def delai_avant_tentative(self) -> float:
        if self.echecs < self.seuil:
            return 0.0
        return min(self.delai_base * 2 ** (self.echecs - self.seuil), self.delai_max)

    def ouvrir(self, mot_de_passe_maitre: str, code_totp: str | None = None) -> Coffre:
        delai = self.delai_avant_tentative()
        if delai:
            self._attendre(delai)

        try:
            self.coffre.ouvrir(mot_de_passe_maitre)  # étapes 1 à 3
        except ErreurAuthentification:
            self._echec()

        if totp_actif(self.coffre):  # étapes 4 et 5
            secret = self.coffre.donnees["totp"]["secret"]
            if code_totp is None or not verifier_code_totp(secret, code_totp):
                self.coffre.verrouiller()
                self._echec()

        self.echecs = 0  # étape 6 : accès autorisé
        return self.coffre

    def _echec(self) -> None:
        self.echecs += 1
        raise ErreurAuthentification() from None
