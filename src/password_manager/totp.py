"""Second facteur TOTP (RFC 6238) : secret, URI otpauth, QR code, vérification.

Ce module est indépendant du coffre ; le lien avec l'ouverture du coffre est
fait dans ``authentification.py``. Le secret TOTP n'est jamais écrit dans un
fichier séparé : il est stocké dans le contenu chiffré du coffre.
Attention : l'image du QR code contient le secret ; elle doit être supprimée
après avoir été scannée.
"""

from __future__ import annotations

import io
import os
import re
from datetime import datetime
from pathlib import Path

import pyotp
import qrcode

EMETTEUR = "GestionnaireMDP"
CHIFFRES = 6
PERIODE = 30  # secondes
FENETRE_TOLERANCE = 1  # ±1 période, soit ±30 s
_FORMAT_CODE = re.compile(rf"\d{{{CHIFFRES}}}")


def generer_secret_totp() -> str:
    """Retourne un secret base32 aléatoire de 160 bits (32 caractères)."""
    return pyotp.random_base32()


def generer_uri_totp(secret: str, nom_compte: str, emetteur: str = EMETTEUR) -> str:
    """Construit l'URI ``otpauth://totp/...`` à scanner par l'application
    d'authentification (Google Authenticator, Aegis, FreeOTP...)."""
    if not nom_compte:
        raise ValueError("Le nom de compte est obligatoire.")
    return pyotp.TOTP(secret, digits=CHIFFRES, interval=PERIODE).provisioning_uri(
        name=nom_compte, issuer_name=emetteur
    )


def _verifier_uri(uri: str) -> None:
    if not isinstance(uri, str) or not uri.startswith("otpauth://totp/"):
        raise ValueError("URI TOTP invalide (attendu : otpauth://totp/...).")
    pyotp.parse_uri(uri)  # lève ValueError si l'URI est mal formée


def generer_qr_code(uri: str, chemin: str | os.PathLike[str]) -> Path:
    """Enregistre le QR code de ``uri`` au format PNG et retourne son chemin."""
    _verifier_uri(uri)
    chemin = Path(chemin)
    qrcode.make(uri).save(chemin)
    if os.name == "posix":
        os.chmod(chemin, 0o600)
    return chemin


def qr_code_texte(uri: str) -> str:
    """Retourne le QR code sous forme de texte, affichable dans un terminal
    (évite d'écrire l'image contenant le secret sur le disque)."""
    _verifier_uri(uri)
    qr = qrcode.QRCode(border=1)
    qr.add_data(uri)
    tampon = io.StringIO()
    qr.print_ascii(out=tampon, invert=True)
    return tampon.getvalue()


def code_courant(secret: str, instant: datetime | float | None = None) -> str:
    """Code TOTP pour ``instant`` (maintenant par défaut). Utile aux tests et
    aux démonstrations."""
    totp = pyotp.TOTP(secret, digits=CHIFFRES, interval=PERIODE)
    return totp.now() if instant is None else totp.at(instant)


def verifier_code_totp(
    secret: str, code: str, instant: datetime | float | None = None
) -> bool:
    """Vérifie un code TOTP avec une tolérance de ±30 secondes.

    Les espaces sont ignorés (« 123 456 »). Tout code qui n'est pas composé
    d'exactement 6 chiffres est refusé. Retourne ``False`` sans lever
    d'exception en cas de secret invalide ou absent.
    """
    if not secret or not isinstance(code, str):
        return False
    code = code.replace(" ", "").strip()
    if not _FORMAT_CODE.fullmatch(code):
        return False
    try:
        totp = pyotp.TOTP(secret, digits=CHIFFRES, interval=PERIODE)
        return totp.verify(code, for_time=instant, valid_window=FENETRE_TOLERANCE)
    except (ValueError, TypeError):  # secret base32 invalide
        return False
