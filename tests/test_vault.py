import os

import pytest

from conftest import MDP_MAITRE, PARAMETRES_RAPIDES
from password_manager.crypto import PARAMETRES_DEFAUT
from password_manager.entries import Entree
from password_manager.vault import (
    TAILLE_ENTETE,
    Coffre,
    CoffreVerrouille,
    ErreurAuthentification,
    ErreurFormatCoffre,
    lire_entete,
)


def _ouvrir(chemin, mdp=MDP_MAITRE):
    c = Coffre(chemin)
    c.ouvrir(mdp)
    return c


def test_creation_produit_un_fichier_sans_donnees_en_clair(coffre, chemin_coffre):
    coffre.ajouter_entree(Entree("banque.fr", "alice", "MotDePasseUltraSecret!"))
    brut = chemin_coffre.read_bytes()
    assert brut.startswith(b"PMGR")
    for secret in (MDP_MAITRE, "MotDePasseUltraSecret!", "banque.fr", "alice"):
        assert secret.encode() not in brut
    assert b"entrees" not in brut  # le JSON n'apparaît pas en clair


def test_mot_de_passe_maitre_trop_court(chemin_coffre):
    with pytest.raises(ValueError):
        Coffre(chemin_coffre, PARAMETRES_RAPIDES).creer("court")
    assert not chemin_coffre.exists()


def test_creation_refuse_d_ecraser_un_coffre(coffre, chemin_coffre):
    with pytest.raises(FileExistsError):
        Coffre(chemin_coffre, PARAMETRES_RAPIDES).creer(MDP_MAITRE)


def test_reouverture_conserve_les_entrees(coffre, chemin_coffre):
    e1 = coffre.ajouter_entree(Entree("a.com", "u1", "p1", url="https://a.com", notes="n"))
    e2 = coffre.ajouter_entree(Entree("b.com", "u2", "p2"))
    avant = [e.vers_dict() for e in coffre.lister_entrees()]
    coffre.verrouiller()

    rouvert = _ouvrir(chemin_coffre)
    assert [e.vers_dict() for e in rouvert.lister_entrees()] == avant
    assert rouvert.obtenir_entree(e1.id).mot_de_passe == "p1"
    assert rouvert.obtenir_entree(e2.id).site == "b.com"


def test_mauvais_mot_de_passe_message_generique(coffre, chemin_coffre):
    with pytest.raises(ErreurAuthentification) as exc:
        _ouvrir(chemin_coffre, "mauvais mot de passe")
    assert str(exc.value) == "Échec de l'authentification."


@pytest.mark.parametrize("position", [TAILLE_ENTETE + 3, -1])
def test_contenu_altere_rejete(coffre, chemin_coffre, position):
    brut = bytearray(chemin_coffre.read_bytes())
    brut[position] ^= 0x01
    chemin_coffre.write_bytes(bytes(brut))
    with pytest.raises(ErreurAuthentification):
        _ouvrir(chemin_coffre)


@pytest.mark.parametrize("position", [5, 15, 25, TAILLE_ENTETE - 1])
def test_entete_altere_rejete(coffre, chemin_coffre, position):
    """Version, paramètres, sel ou nonce modifiés : l'en-tête est authentifié."""
    brut = bytearray(chemin_coffre.read_bytes())
    brut[position] ^= 0x01
    chemin_coffre.write_bytes(bytes(brut))
    with pytest.raises((ErreurAuthentification, ErreurFormatCoffre)):
        _ouvrir(chemin_coffre)


def test_fichier_qui_n_est_pas_un_coffre(tmp_path):
    chemin = tmp_path / "faux.bin"
    chemin.write_bytes(b"ceci n'est pas un coffre, juste du texte" * 2)
    with pytest.raises(ErreurFormatCoffre):
        _ouvrir(chemin)


def test_fichier_tronque(coffre, chemin_coffre):
    chemin_coffre.write_bytes(chemin_coffre.read_bytes()[: TAILLE_ENTETE + 4])
    with pytest.raises(ErreurFormatCoffre):
        _ouvrir(chemin_coffre)


def test_entete_lisible_avant_dechiffrement(coffre, chemin_coffre):
    entete = lire_entete(chemin_coffre)
    assert entete.version == 1
    assert entete.parametres == PARAMETRES_RAPIDES
    assert len(entete.sel) == 16 and len(entete.nonce) == 12


def test_parametres_par_defaut_inscrits_dans_l_entete(tmp_path):
    chemin = tmp_path / "vault.bin"
    Coffre(chemin).creer(MDP_MAITRE)
    assert lire_entete(chemin).parametres == PARAMETRES_DEFAUT


def test_nonce_different_a_chaque_sauvegarde(coffre, chemin_coffre):
    nonces = set()
    for _ in range(5):
        coffre.sauvegarder()
        nonces.add(lire_entete(chemin_coffre).nonce)
    assert len(nonces) == 5


def test_sel_conserve_entre_sauvegardes(coffre, chemin_coffre):
    sel = lire_entete(chemin_coffre).sel
    coffre.sauvegarder()
    assert lire_entete(chemin_coffre).sel == sel


def test_verrouillage(coffre):
    coffre.verrouiller()
    assert not coffre.est_ouvert
    with pytest.raises(CoffreVerrouille):
        coffre.lister_entrees()
    with pytest.raises(CoffreVerrouille):
        coffre.sauvegarder()


def test_gestionnaire_de_contexte_verrouille(chemin_coffre):
    with Coffre(chemin_coffre, PARAMETRES_RAPIDES) as c:
        c.creer(MDP_MAITRE)
        assert c.est_ouvert
    assert not c.est_ouvert


def test_repr_ne_revele_rien(coffre):
    assert MDP_MAITRE not in repr(coffre)


def test_sauvegarde_bak_contient_la_version_precedente(coffre, chemin_coffre):
    version_1 = chemin_coffre.read_bytes()
    coffre.ajouter_entree(Entree("a.com", "u", "p"))
    assert coffre.chemin_sauvegarde.read_bytes() == version_1
    # la sauvegarde reste un coffre valide et chiffré
    ancien = _ouvrir(coffre.chemin_sauvegarde)
    assert ancien.lister_entrees() == []


def test_ecriture_atomique_en_cas_d_echec(coffre, chemin_coffre, monkeypatch):
    coffre.ajouter_entree(Entree("a.com", "u", "p"))
    avant = chemin_coffre.read_bytes()

    def remplacement_en_panne(*_):
        raise OSError("panne simulée")

    monkeypatch.setattr(os, "replace", remplacement_en_panne)
    with pytest.raises(OSError):
        coffre.ajouter_entree(Entree("b.com", "u", "p"))
    monkeypatch.undo()

    assert chemin_coffre.read_bytes() == avant  # fichier intact
    restes = [p.name for p in chemin_coffre.parent.iterdir() if p.suffix == ".tmp"]
    assert restes == []  # aucun fichier temporaire abandonné


@pytest.mark.skipif(os.name != "posix", reason="droits Unix uniquement")
def test_droits_600(coffre, chemin_coffre):
    coffre.sauvegarder()
    assert chemin_coffre.stat().st_mode & 0o777 == 0o600
    assert coffre.chemin_sauvegarde.stat().st_mode & 0o777 == 0o600


def test_secret_totp_stocke_dans_le_contenu_chiffre(coffre, chemin_coffre):
    coffre.donnees["totp"] = {"actif": True, "secret": "JBSWY3DPEHPK3PXP"}
    coffre.sauvegarder()
    assert b"JBSWY3DPEHPK3PXP" not in chemin_coffre.read_bytes()
    assert _ouvrir(chemin_coffre).donnees["totp"]["secret"] == "JBSWY3DPEHPK3PXP"
