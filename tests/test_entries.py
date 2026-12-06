import pytest

from conftest import MDP_MAITRE
from password_manager.entries import (
    Entree,
    EntreeIntrouvable,
    ajouter_entree,
    modifier_entree,
    obtenir_entree,
    rechercher_entrees,
    supprimer_entree,
)
from password_manager.vault import Coffre


def _rouvrir(coffre):
    c = Coffre(coffre.chemin)
    c.ouvrir(MDP_MAITRE)
    return c


def test_entree_identifiant_stable_et_unique():
    e1, e2 = Entree("a", "u", "p"), Entree("a", "u", "p")
    assert e1.id != e2.id
    assert Entree.depuis_dict(e1.vers_dict()).id == e1.id


def test_entree_site_obligatoire():
    with pytest.raises(ValueError):
        Entree("  ", "u", "p")


def test_entree_types_verifies():
    with pytest.raises(TypeError):
        Entree("a", "u", 1234)


def test_repr_masque_le_mot_de_passe():
    assert "secret123" not in repr(Entree("a", "u", "secret123"))


def test_ajout_et_obtention(coffre):
    e = ajouter_entree(coffre, Entree("mail.fr", "bob", "pw", url="https://mail.fr"))
    lu = obtenir_entree(coffre, e.id)
    assert lu.vers_dict() == e.vers_dict()
    assert obtenir_entree(_rouvrir(coffre), e.id).mot_de_passe == "pw"


def test_ajout_doublon_refuse(coffre):
    e = ajouter_entree(coffre, Entree("a", "u", "p"))
    with pytest.raises(ValueError):
        ajouter_entree(coffre, Entree("b", "u", "p", id=e.id))


def test_obtenir_entree_inexistante(coffre):
    with pytest.raises(EntreeIntrouvable):
        obtenir_entree(coffre, "inexistant")


def test_modification_persistee(coffre):
    e = ajouter_entree(coffre, Entree("a.com", "u", "ancien"))
    m = modifier_entree(coffre, e.id, {"mot_de_passe": "nouveau", "notes": "maj"})
    assert m.id == e.id and m.mot_de_passe == "nouveau" and m.notes == "maj"
    assert m.cree_le == e.cree_le
    rouvert = _rouvrir(coffre)
    assert obtenir_entree(rouvert, e.id).mot_de_passe == "nouveau"


@pytest.mark.parametrize("donnees", [{"id": "autre"}, {"inconnu": "x"}, {"site": ""}])
def test_modification_invalide_refusee(coffre, donnees):
    e = ajouter_entree(coffre, Entree("a.com", "u", "p"))
    with pytest.raises(ValueError):
        modifier_entree(coffre, e.id, donnees)
    assert obtenir_entree(coffre, e.id).vers_dict() == e.vers_dict()


def test_suppression_persistee(coffre):
    e = ajouter_entree(coffre, Entree("a.com", "u", "p"))
    garde = ajouter_entree(coffre, Entree("b.com", "u", "p"))
    supprimer_entree(coffre, e.id)
    with pytest.raises(EntreeIntrouvable):
        obtenir_entree(coffre, e.id)
    rouvert = _rouvrir(coffre)
    assert [x.id for x in rouvert.lister_entrees()] == [garde.id]
    with pytest.raises(EntreeIntrouvable):
        supprimer_entree(rouvert, e.id)


def test_recherche(coffre):
    ajouter_entree(coffre, Entree("GitHub", "alice", "secret-git", url="https://github.com"))
    ajouter_entree(coffre, Entree("Banque", "alice.dupont", "x", notes="compte joint"))
    ajouter_entree(coffre, Entree("Forum", "bob", "y"))

    assert [e.site for e in rechercher_entrees(coffre, "github")] == ["GitHub"]
    assert {e.site for e in rechercher_entrees(coffre, "ALICE")} == {"GitHub", "Banque"}
    assert [e.site for e in rechercher_entrees(coffre, "joint")] == ["Banque"]
    assert len(rechercher_entrees(coffre, "")) == 3
    # le mot de passe n'est jamais un critère de recherche
    assert rechercher_entrees(coffre, "secret-git") == []


def test_methodes_raccourcis_du_coffre(coffre):
    e = coffre.ajouter_entree(Entree("a.com", "u", "p"))
    assert coffre.obtenir_entree(e.id).site == "a.com"
    coffre.modifier_entree(e.id, {"site": "b.com"})
    assert [x.site for x in coffre.rechercher_entrees("b.")] == ["b.com"]
    coffre.supprimer_entree(e.id)
    assert coffre.lister_entrees() == []
