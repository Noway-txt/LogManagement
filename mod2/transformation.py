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


import re
import ipaddress


# ============================================================
# I) FILTRAGE INTELLIGENT
# ============================================================

def log_valide(log):

    # Exclure None et 0
    if log is None or log == 0:
        return False

    # Vérifier que le log est un dictionnaire
    if not isinstance(log, dict):
        return False

    # Vérifier la sévérité
    severites_valides = ("INFO", "WARNING", "ERROR", "CRITICAL")

    severite = log.get("severite")

    if not isinstance(severite, str):
        return False

    if severite.strip().upper() not in severites_valides:
        return False

    # Vérifier le format user_XXX
    utilisateur = log.get("user")

    if not isinstance(utilisateur, str):
        return False

    if re.fullmatch(r"user_\d{4}", utilisateur.strip()) is None:
        return False

    # Vérifier que l'adresse IP est une IPv4 valide
    try:
        ipaddress.IPv4Address(str(log.get("ipaddress")))
    except (ValueError, TypeError):
        return False

    return True


def filtrer_logs(logs):
    return list(filter(lambda log: log_valide(log), logs))


# ============================================================
# II) TRANSFORMATIONS ET NORMALISATION
# ============================================================

def normaliser_dictionnaire(dictionnaire):

    resultat = {}

    for cle, valeur in dictionnaire.items():

        # Mettre les clés en majuscules
        nouvelle_cle = cle.upper() if isinstance(cle, str) else cle

        # Nettoyer les chaînes de caractères
        if isinstance(valeur, str):
            nouvelle_valeur = " ".join(valeur.split())

        # Normaliser les dictionnaires JSON imbriqués
        elif isinstance(valeur, dict):
            nouvelle_valeur = normaliser_dictionnaire(valeur)

        else:
            nouvelle_valeur = valeur

        resultat[nouvelle_cle] = nouvelle_valeur

    return resultat


def normaliser_log(log):

    log_normalise = normaliser_dictionnaire(log)

    # Mettre la sévérité en majuscules
    log_normalise["SEVERITE"] = log_normalise["SEVERITE"].upper()

    # Convertir l'adresse IP en texte IPv4 standard
    log_normalise["IPADDRESS"] = str(
        ipaddress.IPv4Address(str(log_normalise["IPADDRESS"]))
    )

    return log_normalise


def normaliser_logs(logs):
    return list(map(normaliser_log, logs))


# ============================================================
# III) MATCH - CASE
# ============================================================

def analyser_structure(donnee):

    match donnee:

        # Chaîne brute
        case str():
            return {
                "TYPE": "CHAINE_BRUTE",
                "CONTENU": " ".join(donnee.split())
            }

        # Dictionnaire JSON
        case dict():
            return {
                "TYPE": "JSON",
                "CONTENU": donnee
            }

        # Tuple de connexion : (adresse IP, port)
        case (ip, port) if isinstance(port, int) and 0 <= port <= 65535:
            try:
                ip_valide = str(ipaddress.IPv4Address(str(ip)))

                return {
                    "TYPE": "TUPLE_CONNEXION",
                    "IP": ip_valide,
                    "PORT": port
                }

            except (ValueError, TypeError):
                return {
                    "TYPE": "TUPLE_INVALIDE",
                    "CONTENU": donnee
                }

        # Structure non reconnue
        case _:
            return {
                "TYPE": "INCONNU",
                "CONTENU": donnee
            }


def analyser_logs(logs):

    resultats = []

    for log in logs:

        # Si le contenu est du JSON
        if log.get("JSON") is not None:
            donnee = log["JSON"]

        # Sinon, récupérer la chaîne brute
        else:
            donnee = log.get("STRING", "")

        resultats.append(analyser_structure(donnee))

    return resultats


# ============================================================
# FONCTION PRINCIPALE
# ============================================================

def traitement_logs(logs):

    # I - Filtrage
    logs_filtres = filtrer_logs(logs)

    # II - Normalisation
    logs_normalises = normaliser_logs(logs_filtres)

    # III - Analyse des structures
    analyses = analyser_logs(logs_normalises)

    return logs_normalises, analyses
