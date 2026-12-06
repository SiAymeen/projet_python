import pytest
from argon2.low_level import Type, hash_secret_raw

from password_manager.crypto import (
    PARAMETRES_DEFAUT,
    TAILLE_CLE,
    TAILLE_NONCE,
    ErreurDechiffrement,
    ParametresArgon2,
    chiffrer,
    dechiffrer,
    deriver_cle,
    generer_sel,
)

RAPIDE = ParametresArgon2(1024, 1, 1)


def test_parametres_par_defaut_conformes_au_cahier_des_charges():
    assert PARAMETRES_DEFAUT.memoire_kio == 64 * 1024  # 64 Mo
    assert PARAMETRES_DEFAUT.iterations == 3
    assert PARAMETRES_DEFAUT.parallelisme == 4


def test_derivation_utilise_argon2id_avec_les_parametres_attendus():
    sel = bytes(range(16))
    attendu = hash_secret_raw(
        secret=b"mot de passe maitre",
        salt=sel,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        type=Type.ID,
    )
    assert deriver_cle("mot de passe maitre", sel) == attendu


def test_derivation_deterministe_et_dependante_du_sel_et_du_mot_de_passe():
    sel = generer_sel()
    cle = deriver_cle("abc", sel, RAPIDE)
    assert len(cle) == TAILLE_CLE
    assert cle == deriver_cle("abc", sel, RAPIDE)
    assert cle != deriver_cle("abd", sel, RAPIDE)
    assert cle != deriver_cle("abc", generer_sel(), RAPIDE)


def test_derivation_normalise_unicode():
    sel = generer_sel()
    compose = "café"  # é précomposé
    decompose = "café"  # e + accent combinant
    assert deriver_cle(compose, sel, RAPIDE) == deriver_cle(decompose, sel, RAPIDE)


@pytest.mark.parametrize("mdp, sel", [("", bytes(16)), ("x", b"court")])
def test_derivation_refuse_entrees_invalides(mdp, sel):
    with pytest.raises(ValueError):
        deriver_cle(mdp, sel, RAPIDE)


def test_sel_aleatoire():
    assert len(generer_sel()) == 16
    assert generer_sel() != generer_sel()


@pytest.fixture
def cle():
    return deriver_cle("cle de test", generer_sel(), RAPIDE)


def test_chiffrement_puis_dechiffrement(cle):
    nonce, contenu = chiffrer(cle, b"donnees secretes", b"entete")
    assert len(nonce) == TAILLE_NONCE
    assert b"donnees secretes" not in contenu
    assert dechiffrer(cle, nonce, contenu, b"entete") == b"donnees secretes"


def test_nonce_different_a_chaque_chiffrement(cle):
    n1, c1 = chiffrer(cle, b"x", b"")
    n2, c2 = chiffrer(cle, b"x", b"")
    assert n1 != n2 and c1 != c2


def test_echec_si_octet_chiffre_modifie(cle):
    nonce, contenu = chiffrer(cle, b"donnees secretes", b"entete")
    altere = bytearray(contenu)
    altere[0] ^= 0x01
    with pytest.raises(ErreurDechiffrement):
        dechiffrer(cle, nonce, bytes(altere), b"entete")


def test_echec_si_tag_modifie(cle):
    nonce, contenu = chiffrer(cle, b"donnees secretes", b"entete")
    altere = contenu[:-1] + bytes([contenu[-1] ^ 0xFF])
    with pytest.raises(ErreurDechiffrement):
        dechiffrer(cle, nonce, altere, b"entete")


def test_echec_si_donnees_associees_modifiees(cle):
    nonce, contenu = chiffrer(cle, b"donnees secretes", b"entete")
    with pytest.raises(ErreurDechiffrement):
        dechiffrer(cle, nonce, contenu, b"entetf")


def test_echec_avec_mauvaise_cle(cle):
    nonce, contenu = chiffrer(cle, b"donnees", b"")
    autre = deriver_cle("autre", generer_sel(), RAPIDE)
    with pytest.raises(ErreurDechiffrement):
        dechiffrer(autre, nonce, contenu, b"")


def test_cle_de_mauvaise_taille_refusee():
    with pytest.raises(ValueError):
        chiffrer(b"trop courte", b"x", b"")
