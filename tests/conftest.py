import pytest

from password_manager.crypto import ParametresArgon2
from password_manager.vault import Coffre

# Paramètres Argon2 allégés pour accélérer les tests ; les paramètres réels
# (64 Mo, 3 itérations, 4 fils) sont vérifiés dans des tests dédiés.
PARAMETRES_RAPIDES = ParametresArgon2(memoire_kio=1024, iterations=1, parallelisme=1)
MDP_MAITRE = "correct horse battery staple"


@pytest.fixture
def chemin_coffre(tmp_path):
    return tmp_path / "vault.bin"


@pytest.fixture
def coffre(chemin_coffre):
    c = Coffre(chemin_coffre, parametres=PARAMETRES_RAPIDES)
    c.creer(MDP_MAITRE)
    yield c
    c.verrouiller()
