
import sys
from pathlib import Path
import re
import ipaddress

# Ajouter la racine du projet au chemin de recherche
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Importation du module 1
from mod1.parsing import get_lignes_liste_fichiers, parsing_ligne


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

    # Vérifier le format user_XXXX (4 chiffres)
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

        # Mettre les clés principales en majuscules
        nouvelle_cle = cle.upper() if isinstance(cle, str) else cle

        # Conserver le JSON tel quel
        if cle == "JSON":
            nouvelle_valeur = valeur

        # Nettoyer les chaînes de caractères
        elif isinstance(valeur, str):
            nouvelle_valeur = " ".join(valeur.split())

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
# IV) FONCTION PRINCIPALE
# ============================================================

def traitement_logs(logs):

    # I - Filtrage
    logs_filtres = filtrer_logs(logs)

    # II - Normalisation
    logs_normalises = normaliser_logs(logs_filtres)

    # III - Analyse des structures
    analyses = analyser_logs(logs_normalises)

    return logs_normalises, analyses


# ============================================================
# V) PROGRAMME PRINCIPAL : TEST DU MODULE 2
# ============================================================

if __name__ == "__main__":

    # 1 - Récupération des logs de base
    logs_base = []

    for ligne in get_lignes_liste_fichiers(["log_test"]):
        logs_base.append(parsing_ligne(ligne))

    # 2 - Affichage des logs de base
    print("\n========== LOGS DE BASE ==========\n")

    for log in logs_base:
        print(log)

    # 3 - Traitement des logs
    logs_modifies, analyses = traitement_logs(logs_base)

    # 4 - Affichage des logs modifiés
    print("\n========== LOGS MODIFIÉS ==========\n")

    for log in logs_modifies:
        print(log)

    # 5 - Affichage des analyses
    print("\n========== ANALYSE DES LOGS ==========\n")

    for analyse in analyses:
        print(analyse)

    # 6 - Résumé
    print("\n========== RÉSUMÉ ==========\n")
    print("Nombre de logs de base :", len(logs_base))
    print("Nombre de logs conservés :", len(logs_modifies))
    print("Nombre de logs analysés :", len(analyses))
