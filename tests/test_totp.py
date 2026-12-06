import time
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest

from conftest import MDP_MAITRE
from password_manager.authentification import (
    ServiceOuverture,
    activer_totp,
    desactiver_totp,
    preparer_activation_totp,
    totp_actif,
)
from password_manager.totp import (
    code_courant,
    generer_qr_code,
    generer_secret_totp,
    generer_uri_totp,
    qr_code_texte,
    verifier_code_totp,
)
from password_manager.vault import Coffre, ErreurAuthentification

SECRET_FICTIF = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"  # 160 bits, fictif
T0 = 1_700_000_000  # instant fixe pour des tests reproductibles


# ------------------------------------------------------------ totp.py isolé
def test_secret_base32_aleatoire():
    s1, s2 = generer_secret_totp(), generer_secret_totp()
    assert s1 != s2
    assert len(s1) == 32
    pyotp.TOTP(s1).now()  # secret base32 valide


def test_uri_otpauth():
    uri = generer_uri_totp(SECRET_FICTIF, "alice@exemple.fr")
    parse = urlparse(uri)
    assert parse.scheme == "otpauth" and parse.netloc == "totp"
    params = parse_qs(parse.query)
    assert params["secret"] == [SECRET_FICTIF]
    assert params["issuer"] == ["GestionnaireMDP"]
    assert pyotp.parse_uri(uri).secret == SECRET_FICTIF


def test_uri_sans_nom_de_compte_refusee():
    with pytest.raises(ValueError):
        generer_uri_totp(SECRET_FICTIF, "")


def test_code_valide_accepte():
    code = pyotp.TOTP(SECRET_FICTIF).at(T0)
    assert verifier_code_totp(SECRET_FICTIF, code, instant=T0)
    assert verifier_code_totp(SECRET_FICTIF, code_courant(SECRET_FICTIF))


def test_code_avec_espaces_accepte():
    code = code_courant(SECRET_FICTIF, T0)
    assert verifier_code_totp(SECRET_FICTIF, f"{code[:3]} {code[3:]}", instant=T0)


def test_tolerance_de_30_secondes():
    code_precedent = code_courant(SECRET_FICTIF, T0 - 30)
    code_suivant = code_courant(SECRET_FICTIF, T0 + 30)
    assert verifier_code_totp(SECRET_FICTIF, code_precedent, instant=T0)
    assert verifier_code_totp(SECRET_FICTIF, code_suivant, instant=T0)


def test_code_expire_rejete():
    ancien = code_courant(SECRET_FICTIF, T0 - 120)
    if ancien != code_courant(SECRET_FICTIF, T0):  # collision improbable
        assert not verifier_code_totp(SECRET_FICTIF, ancien, instant=T0)


@pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef", "12a456", None])
def test_code_mal_forme_rejete(code):
    assert not verifier_code_totp(SECRET_FICTIF, code, instant=T0)


def test_code_d_un_autre_secret_rejete():
    autre = generer_secret_totp()
    code = code_courant(autre, T0)
    if code not in {code_courant(SECRET_FICTIF, T0 + d) for d in (-30, 0, 30)}:
        assert not verifier_code_totp(SECRET_FICTIF, code, instant=T0)


def test_secret_invalide_ne_leve_pas():
    assert not verifier_code_totp("pas du base32 !", "123456")
    assert not verifier_code_totp("", "123456")


def test_qr_code_png(tmp_path):
    uri = generer_uri_totp(SECRET_FICTIF, "alice")
    chemin = generer_qr_code(uri, tmp_path / "qr.png")
    assert chemin.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_qr_code_texte():
    texte = qr_code_texte(generer_uri_totp(SECRET_FICTIF, "alice"))
    assert len(texte.splitlines()) > 10


@pytest.mark.parametrize("uri", ["https://exemple.fr", "otpauth://hotp/x?secret=A", ""])
def test_qr_code_uri_invalide(tmp_path, uri):
    with pytest.raises(ValueError):
        generer_qr_code(uri, tmp_path / "qr.png")


# ------------------------------------------------- activation dans le coffre
def test_activation_avec_premier_code_valide(coffre):
    secret, uri = preparer_activation_totp("alice")
    assert secret in uri
    assert not totp_actif(coffre)
    assert activer_totp(coffre, secret, code_courant(secret))
    assert totp_actif(coffre)

    rouvert = Coffre(coffre.chemin)
    rouvert.ouvrir(MDP_MAITRE)
    assert rouvert.donnees["totp"] == {"actif": True, "secret": secret}
    assert secret.encode() not in coffre.chemin.read_bytes()


def test_activation_refusee_si_premier_code_faux(coffre):
    secret, _ = preparer_activation_totp("alice")
    assert not activer_totp(coffre, secret, _mauvais_code(secret))
    assert not totp_actif(coffre)


def test_desactivation_exige_un_code(coffre):
    secret, _ = preparer_activation_totp("alice")
    activer_totp(coffre, secret, code_courant(secret))
    assert not desactiver_totp(coffre, "abcdef")
    assert totp_actif(coffre)
    assert desactiver_totp(coffre, code_courant(secret))
    assert not totp_actif(coffre)


# ------------------------------------------------- ouverture à deux facteurs
@pytest.fixture
def coffre_totp(coffre):
    secret, _ = preparer_activation_totp("alice")
    activer_totp(coffre, secret, code_courant(secret))
    coffre.verrouiller()
    return Coffre(coffre.chemin), secret


def _mauvais_code(secret):
    maintenant = time.time()
    valides = {code_courant(secret, maintenant + d) for d in (-60, -30, 0, 30, 60)}
    return next(c for c in ("000000", "111111", "222222", "333333", "444444", "555555")
                if c not in valides)


def test_ouverture_reussie_avec_les_deux_facteurs(coffre_totp):
    c, secret = coffre_totp
    service = ServiceOuverture(c, attendre=lambda _: None)
    assert service.ouvrir(MDP_MAITRE, code_courant(secret)).est_ouvert


def test_mauvais_code_meme_message_que_mauvais_mot_de_passe(coffre_totp):
    c, secret = coffre_totp
    service = ServiceOuverture(c, attendre=lambda _: None)
    with pytest.raises(ErreurAuthentification) as e1:
        service.ouvrir("mauvais mot de passe", code_courant(secret))
    with pytest.raises(ErreurAuthentification) as e2:
        service.ouvrir(MDP_MAITRE, _mauvais_code(secret))
    with pytest.raises(ErreurAuthentification) as e3:
        service.ouvrir(MDP_MAITRE, None)
    assert str(e1.value) == str(e2.value) == str(e3.value)
    assert not c.est_ouvert  # le coffre est reverrouillé après un mauvais code


def test_ouverture_sans_totp_active(coffre):
    coffre.verrouiller()
    service = ServiceOuverture(Coffre(coffre.chemin))
    assert service.ouvrir(MDP_MAITRE).est_ouvert


def test_delai_croissant_apres_trois_echecs(coffre_totp):
    c, secret = coffre_totp
    attentes = []
    service = ServiceOuverture(c, delai_base=1.0, delai_max=4.0, attendre=attentes.append)
    for _ in range(6):
        with pytest.raises(ErreurAuthentification):
            service.ouvrir(MDP_MAITRE, _mauvais_code(secret))
    # 3 premières tentatives sans délai, puis 1, 2, 4 (plafond)
    assert attentes == [1.0, 2.0, 4.0]
    assert service.delai_avant_tentative() == 4.0

    service.ouvrir(MDP_MAITRE, code_courant(secret))
    assert attentes[-1] == 4.0 and service.echecs == 0
    assert service.delai_avant_tentative() == 0.0
