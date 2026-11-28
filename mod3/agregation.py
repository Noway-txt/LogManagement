"""Module 3 : agregation et traitement de donnees avance.

Ce module recoit les logs deja normalises par le module 2
(liste de dictionnaires dont les cles sont en MAJUSCULES : "SEVERITE",
"IPADDRESS", "USER", "JSON", ...) et en tire des statistiques.
"""

from collections import defaultdict
from typing import Iterable

# Severites considerees comme des erreurs
SEVERITES_ERREUR = frozenset({"ERROR", "CRITICAL"})

# Liste noire d'exemple. frozenset = ensemble immuable, impossible a modifier
# par erreur ailleurs dans le programme.
# 198.51.100.23 agit comme une log inactive 
BLACKLIST_PAR_DEFAUT = frozenset({"203.0.113.76", "198.51.100.23"})


# ============================================================
# I) ENSEMBLES ET UNICITE
# ============================================================

def ips_en_erreur(logs: Iterable[dict]) -> set:
    """Retourne l'ensemble des IP uniques ayant genere une erreur."""
    return {
        log["IPADDRESS"]
        for log in logs
        if log.get("SEVERITE") in SEVERITES_ERREUR and log.get("IPADDRESS")
    }


def ips_actives(logs: Iterable[dict]) -> set:
    """Retourne l'ensemble des IP uniques vues dans les logs."""
    return {log["IPADDRESS"] for log in logs if log.get("IPADDRESS")}


def comparer_ips(actives: set, blacklist: frozenset = BLACKLIST_PAR_DEFAUT) -> dict:
    """Operations d'ensembles entre les IP actives et la liste noire."""
    return {
        "UNION": actives | blacklist,
        "INTERSECTION": actives & blacklist,
        "ACTIVES_NON_BLACKLISTEES": actives - blacklist,
        "BLACKLISTEES_INACTIVES": blacklist - actives, # Dans le moniteur série va afficher un frozenset car frozenset - set = frozenset
        "DIFFERENCE_SYMETRIQUE": actives ^ blacklist,
    }


# ============================================================
# II) ACCUMULATION DYNAMIQUE
# ============================================================

def compter_par_champ(logs: Iterable[dict], champ: str) -> dict:
    """Compte les occurrences de chaque valeur d'un champ (ex: "SEVERITE", "USER")."""
    compteur = defaultdict(int)  # une cle absente vaut 0 : pas de KeyError
    for log in logs:
        compteur[log.get(champ, "INCONNU")] += 1
    return dict(compteur)  # on rend un dict normal pour eviter les creations de cles accidentelles


# ============================================================
# III) DETECTION DE FORCE BRUTE
# ============================================================

def est_tentative_connexion(log: dict) -> bool:
    """Vrai si le log decrit une tentative de connexion (reussie ou non)."""
    donnees = log.get("JSON")
    if not isinstance(donnees, dict):
        return False
    # Les cles du JSON ont ete mises en majuscules par le module 2 : on les remet en minuscules
    donnees = {cle.lower(): valeur for cle, valeur in donnees.items()}
    return donnees.get("action") == "login"


def est_echec_connexion(log: dict) -> bool:
    """Vrai si la tentative de connexion a echoue ("success" vaut false)."""
    donnees = {cle.lower(): valeur for cle, valeur in log["JSON"].items()}
    return donnees.get("success") is False


def detecter_force_brute(logs: Iterable[dict], seuil: int = 5) -> dict:
    """Detecte les IP avec `seuil` echecs de connexion CONSECUTIFS ou plus.

    Les logs doivent etre dans l'ordre chronologique (ordre du fichier).

    Returns:
        dict: {"SUSPECTES": set d'IP, "SANS_ATTAQUE": set d'IP}

    Raises:
        ValueError: si le seuil est inferieur a 1.
    """
    if seuil < 1:
        raise ValueError(f"Le seuil doit etre >= 1 (obtenu : {seuil})")

    # Etape 1 : pour chaque IP, la liste de ses tentatives (True = echec, False = succes)
    tentatives_par_ip = defaultdict(list)
    for log in logs:
        if not est_tentative_connexion(log):
            continue  # on saute tout ce qui n'est pas une connexion
        tentatives_par_ip[log["IPADDRESS"]].append(est_echec_connexion(log))

    # Etape 2 : pour chaque IP, on parcourt ses tentatives en comptant les echecs de suite
    suspectes = set()
    sans_attaque = set()
    for ip, resultats in tentatives_par_ip.items():
        position = 0
        echecs_consecutifs = 0

        while position < len(resultats):
            if resultats[position]:
                echecs_consecutifs += 1
            else:
                echecs_consecutifs = 0  # un succes casse la serie

            if echecs_consecutifs >= seuil:
                suspectes.add(ip)
                break  # attaque trouvee : inutile de continuer pour cette IP

            position += 1
        else:
            # Le while s'est termine SANS break : toutes les tentatives ont ete
            # analysees et aucune serie n'a atteint le seuil
            sans_attaque.add(ip)

    return {"SUSPECTES": suspectes, "SANS_ATTAQUE": sans_attaque}


# ============================================================
# FONCTION PRINCIPALE
# ============================================================

def traitement_agregation(
    logs: list,
    blacklist: frozenset = BLACKLIST_PAR_DEFAUT,
    seuil: int = 5,
) -> dict:
    """Lance toute l'agregation. `logs` doit etre une liste (on la parcourt plusieurs fois)."""
    actives = ips_actives(logs)
    return {
        "IPS_EN_ERREUR": ips_en_erreur(logs),
        "COMPARAISON_BLACKLIST": comparer_ips(actives, blacklist),
        "NB_PAR_SEVERITE": compter_par_champ(logs, "SEVERITE"),
        "NB_PAR_USER": compter_par_champ(logs, "USER"),
        "FORCE_BRUTE": detecter_force_brute(logs, seuil),
    }
