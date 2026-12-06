import secrets
import string

import pytest

from password_manager import generator
from password_manager.generator import (
    AMBIGUS,
    SYMBOLES,
    charger_liste_mots,
    entropie_mot_de_passe,
    generer_mot_de_passe,
    generer_phrase_de_passe,
)

CLASSES = {
    "minuscules": set(string.ascii_lowercase),
    "majuscules": set(string.ascii_uppercase),
    "chiffres": set(string.digits),
    "symboles": set(SYMBOLES),
}


@pytest.mark.parametrize("longueur", [8, 16, 64])
def test_longueurs_limites(longueur):
    assert len(generer_mot_de_passe(longueur)) == longueur


@pytest.mark.parametrize("longueur", [0, 7, 65, 1000, -1])
def test_longueur_hors_limites_refusee(longueur):
    with pytest.raises(ValueError):
        generer_mot_de_passe(longueur)


@pytest.mark.parametrize("longueur", ["12", 12.0, True])
def test_longueur_non_entiere_refusee(longueur):
    with pytest.raises(TypeError):
        generer_mot_de_passe(longueur)


def test_aucune_classe_refusee():
    with pytest.raises(ValueError):
        generer_mot_de_passe(12, False, False, False, False)


@pytest.mark.parametrize(
    "options",
    [
        {"minuscules": True, "majuscules": False, "chiffres": False, "symboles": False},
        {"minuscules": False, "majuscules": True, "chiffres": True, "symboles": False},
        {"minuscules": True, "majuscules": True, "chiffres": True, "symboles": True},
        {"minuscules": False, "majuscules": False, "chiffres": True, "symboles": True},
    ],
)
def test_combinaisons_de_classes(options):
    actives = [nom for nom, actif in options.items() if actif]
    autorises = set().union(*(CLASSES[n] for n in actives))
    for _ in range(50):
        mdp = generer_mot_de_passe(8, **options)
        assert set(mdp) <= autorises
        for nom in actives:  # chaque classe choisie est représentée
            assert set(mdp) & CLASSES[nom]


def test_caracteres_ambigus_exclus():
    for _ in range(200):
        assert not set(generer_mot_de_passe(64, exclure_ambigus=True)) & AMBIGUS


def test_mots_de_passe_differents():
    assert len({generer_mot_de_passe(16) for _ in range(100)}) == 100


def test_entropie():
    assert entropie_mot_de_passe(10, True, False, False, False) == pytest.approx(10 * 4.7004, 1e-3)


def test_generateur_utilise_secrets(monkeypatch):
    appels = {"choice": 0, "randbelow": 0}
    vrai_choice, vrai_randbelow = secrets.choice, secrets.randbelow

    def choice(seq):
        appels["choice"] += 1
        return vrai_choice(seq)

    def randbelow(n):
        appels["randbelow"] += 1
        return vrai_randbelow(n)

    monkeypatch.setattr(generator.secrets, "choice", choice)
    monkeypatch.setattr(generator.secrets, "randbelow", randbelow)
    generer_mot_de_passe(20)
    assert appels["choice"] == 20
    assert appels["randbelow"] == 19  # mélange de Fisher-Yates
    generer_phrase_de_passe(5)
    assert appels["choice"] == 25


def test_module_random_non_utilise():
    assert "random" not in vars(generator)


# -------------------------------------------------------- phrases de passe
def test_liste_de_mots():
    mots = charger_liste_mots()
    assert len(mots) >= 1024
    assert len(set(mots)) == len(mots)
    assert all(m.isalpha() and m.islower() and m.isascii() for m in mots)


def test_phrase_composee_de_mots_de_la_liste():
    mots = set(charger_liste_mots())
    phrase = generer_phrase_de_passe(6)
    parties = phrase.split("-")
    assert len(parties) == 6
    assert set(parties) <= mots


def test_phrase_separateur_et_liste_personnalisee():
    phrase = generer_phrase_de_passe(4, separateur=" ", liste_mots=["alpha", "beta"])
    assert set(phrase.split(" ")) <= {"alpha", "beta"}


@pytest.mark.parametrize("n", [0, 3, 21])
def test_phrase_nombre_de_mots_hors_limites(n):
    with pytest.raises(ValueError):
        generer_phrase_de_passe(n)


def test_liste_diceware_avec_numeros(tmp_path):
    fichier = tmp_path / "liste.txt"
    fichier.write_text("11111\tabaque\n11112\tabats\n11113\tabbaye\n", encoding="utf-8")
    assert charger_liste_mots(fichier) == ("abaque", "abats", "abbaye")
