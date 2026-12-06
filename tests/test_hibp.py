import pytest
import requests

from password_manager import hibp
from password_manager.hibp import (
    URL_API,
    calculer_sha1,
    compter_apparitions,
    decouper_hash,
    verifier_fuite,
)

# SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
PREFIXE = "5BAA6"
SUFFIXE = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"


class FausseReponse:
    def __init__(self, texte="", statut=200):
        self.text = texte
        self.status_code = statut

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class FausseSession:
    """Simule l'API et enregistre tout ce qui lui est transmis."""

    def __init__(self, reponse=None, exception=None):
        self.reponse = reponse or FausseReponse()
        self.exception = exception
        self.appels = []

    def get(self, url, headers=None, timeout=None):
        self.appels.append({"url": url, "headers": headers, "timeout": timeout})
        if self.exception:
            raise self.exception
        return self.reponse


def test_sha1_et_decoupage():
    assert calculer_sha1("password") == PREFIXE + SUFFIXE
    prefixe, suffixe = decouper_hash("password")
    assert (prefixe, suffixe) == (PREFIXE, SUFFIXE)
    assert len(prefixe) == 5 and len(suffixe) == 35


def test_sha1_unicode():
    assert len(calculer_sha1("mötdepässe€")) == 40


def test_seul_le_prefixe_est_transmis():
    session = FausseSession(FausseReponse(f"{SUFFIXE}:42\n"))
    verifier_fuite("password", session=session)
    assert len(session.appels) == 1
    appel = session.appels[0]
    assert appel["url"] == URL_API + PREFIXE
    # tout ce qui est transmis, hors l'URL fixe du service
    transmis = (appel["url"].removeprefix(URL_API) + repr(appel["headers"])).upper()
    assert SUFFIXE not in transmis
    assert "PASSWORD" not in transmis
    assert appel["url"].startswith("https://")
    assert appel["timeout"] == hibp.DELAI_DEFAUT
    assert appel["headers"]["Add-Padding"] == "true"


def test_mot_de_passe_compromis():
    reponse = FausseReponse(
        "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n"
        f"{SUFFIXE}:3861493\r\n"
        "011053FD0102E94D6AE2F8B83D76FAF94F6:0\r\n"
    )
    resultat = verifier_fuite("password", session=FausseSession(reponse))
    assert resultat["statut"] == "ok"
    assert resultat["apparitions"] == 3861493
    assert resultat["compromis"] is True


def test_aucune_apparition():
    reponse = FausseReponse("0018A45C4D1DEF81644B54AB7F969B88D65:1\n")
    resultat = verifier_fuite("password", session=FausseSession(reponse))
    assert resultat == {
        "statut": "ok",
        "apparitions": 0,
        "compromis": False,
        "message": "Aucune apparition trouvée dans les fuites connues.",
    }


def test_suffixe_en_minuscules_reconnu():
    assert compter_apparitions(f"{SUFFIXE.lower()}:7", SUFFIXE) == 7


def test_ligne_de_remplissage_a_zero():
    assert compter_apparitions(f"{SUFFIXE}:0", SUFFIXE) == 0


@pytest.mark.parametrize(
    "exception",
    [requests.ConnectionError("hors réseau"), requests.Timeout("trop long")],
)
def test_panne_reseau_statut_indisponible(exception):
    resultat = verifier_fuite("password", session=FausseSession(exception=exception))
    assert resultat["statut"] == "indisponible"
    assert resultat["apparitions"] is None
    assert resultat["compromis"] is None


def test_erreur_http_indisponible():
    session = FausseSession(FausseReponse("", statut=503))
    assert verifier_fuite("password", session=session)["statut"] == "indisponible"


def test_reponse_mal_formee_indisponible():
    session = FausseSession(FausseReponse("<html>erreur</html>"))
    assert verifier_fuite("password", session=session)["statut"] == "indisponible"


def test_mode_hors_ligne_aucun_appel():
    session = FausseSession()
    resultat = verifier_fuite("password", hors_ligne=True, session=session)
    assert resultat["statut"] == "indisponible"
    assert session.appels == []


def test_indisponible_distinct_de_aucune_apparition():
    ok = verifier_fuite("x", session=FausseSession(FausseReponse("")))
    ko = verifier_fuite("x", session=FausseSession(exception=requests.ConnectionError()))
    assert ok["statut"] != ko["statut"]
    assert ok["apparitions"] == 0 and ko["apparitions"] is None


def test_mot_de_passe_vide_refuse():
    with pytest.raises(ValueError):
        verifier_fuite("", session=FausseSession())


def test_requests_utilise_par_defaut(monkeypatch):
    session = FausseSession(FausseReponse(f"{SUFFIXE}:1"))
    monkeypatch.setattr(hibp.requests, "get", session.get)
    assert verifier_fuite("password")["apparitions"] == 1
    assert session.appels[0]["url"].endswith(PREFIXE)
