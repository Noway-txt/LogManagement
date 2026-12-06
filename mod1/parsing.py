from datetime import datetime
import ipaddress
import json

def get_lignes(fichier):
    chemin = f"./data/logs/{fichier}.txt"
    try: 
        with open(chemin, mode="r", encoding="utf-8") as f:
            for ligne in f:
                yield ligne.rstrip("\n")
    except FileNotFoundError as e:
        raise FileNotFoundError(f"Chemin vers le fichier de log incorrecte : {chemin}") from e

def get_lignes_liste_fichiers(liste_nom_fichier : list):
    for nom_fichier in liste_nom_fichier:
        try: 
            yield from get_lignes(nom_fichier)
        except FileNotFoundError as e:
            print(f"Fichier ignoré : {e}")
            continue

def parsing_ligne(ligne : str):
    """Transforme une ligne de log en dictionnaire.

    Args:
        ligne: la ligne brute, avec les champs séparés par " | ".

    Returns:
        dict: Les clés sont "datetime", "severite", "ipaddress", "user", "metadata", "JSON" (si =None, regarder dans "string").
            "metadata" est un tuple immuable (ipaddress, user, severite).

    Raises:
        ValueError: si la ligne n'a pas le bon nombre de champs.
    """
    liste_data = ligne.split('|')

    if len(liste_data) != 5:
        raise ValueError(f"La ligne n'a pas le bon nombre d'objtes : obtenu : {len(liste_data)}, attendu : 5")
    
    #on enlève les espaces
    for n, x in enumerate(liste_data):
        liste_data[n]= x.strip()

    #Initialisation du dictionnaire que la fonction renvoie, 
    dict_parsing = {}

   
    #l'horodatage est au format iso donc on peut directement :
    dict_parsing["datetime"] = datetime.fromisoformat(liste_data[0].replace("Z", "+00:00"))

    dict_parsing["severite"] = liste_data[1]

    try:
        ip = ipaddress.ip_address(liste_data[2])
    except ValueError:
        ip = None

    dict_parsing["ipaddress"] = ip

    dict_parsing["user"] = liste_data[3]

    # métadonnées fixes sous forme de tuple (immuable)
    dict_parsing["metadata"] = (ip, liste_data[3], liste_data[1])

    try: 
        jsonData = json.loads(liste_data[4])
    except json.JSONDecodeError:
        dict_parsing["JSON"] = None
        dict_parsing["string"] = liste_data[4]
    else:
        dict_parsing["JSON"] = jsonData

    return dict_parsing