import sys
from pathlib import Path

# Temporaire (dev) : ajoute la racine du projet au chemin de recherche
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mod1.parsing import get_lignes_liste_fichiers, parsing_ligne

from mod1.parsing import get_lignes_liste_fichiers, parsing_ligne


#--------------------------------------------------------------------------------------------

#exemple d'utilisation de ces programmes : 
for ligne in get_lignes_liste_fichiers(["log_test", "autre"]):
    print(parsing_ligne(ligne))

#si le fichier n'existe pas, il est skip 
#va prendre dans le dossier /logs, a seulement besoin du nom du fichier (sans .txt)