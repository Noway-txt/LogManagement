"""Point d'entree du projet LogManager.

Pipeline complet pilote depuis un petit menu textuel :
    Module 1 : lecture (generateurs) et parsing des logs
    Module 2 : filtrage, normalisation, analyse de structure
    Module 3 : agregation (set, defaultdict, force brute)
    Module 4 : moteur de regles de securite et audit

A lancer depuis la racine du projet :  python main.py
"""

from itertools import islice
from pathlib import Path
from typing import Callable, Iterator

from mod1.parsing import get_lignes_liste_fichiers, parsing_ligne
from mod2.transformation import traitement_logs
from mod3.agregation import compter_par_champ, traitement_agregation
from mod4.rules import apply_security_rules, exporter_rapport

DOSSIER_LOGS = Path("data/logs")
FICHIER_RAPPORT = "rapport_audit.json"

MENU = """
========== LogManager ==========
1. Ajouter des fichiers a la liste
2. Voir la configuration actuelle
3. Choisir le nombre de logs a lire par fichier
4. Modifier le seuil de detection de force brute
5. Lancer l'analyse
6. Exporter le dernier rapport (JSON)
0. Quitter
"""


# ============================================================
# I) CONFIGURATION (modifiee par le menu)
# ============================================================

def nouvelle_config() -> dict:
    """Configuration de depart : aucun fichier, tous les logs, seuil de 5."""
    return {
        "fichiers": [],      # noms de fichiers sans ".txt"
        "limite": None,      # None = tous les logs, sinon un entier
        "seuil": 5,          # echecs consecutifs pour la force brute
        "rapport": None,     # rempli apres une analyse
    }


def fichiers_disponibles() -> list[str]:
    """Noms (sans .txt) des fichiers presents dans data/logs."""
    return sorted(chemin.stem for chemin in DOSSIER_LOGS.glob("*.txt"))


def ajouter_fichiers(config: dict) -> None:
    """Demande des noms de fichiers et les ajoute a la liste."""
    disponibles = fichiers_disponibles()
    print(f"Fichiers disponibles : {', '.join(disponibles) or 'aucun'}")
    saisie = input("Nom(s) a ajouter (separes par un espace) : ")

    for nom in saisie.replace(",", " ").split():
        nom = nom.removesuffix(".txt")
        if nom not in disponibles:
            print(f"  '{nom}' introuvable dans {DOSSIER_LOGS}, ignore.")
        elif nom in config["fichiers"]:
            print(f"  '{nom}' est deja dans la liste.")
        else:
            config["fichiers"].append(nom)
            print(f"  '{nom}' ajoute.")


def afficher_config(config: dict) -> None:
    """Affiche la configuration actuelle."""
    limite = config["limite"] if config["limite"] is not None else "tous"
    print(f"Fichiers : {', '.join(config['fichiers']) or 'aucun'}")
    print(f"Logs lus par fichier : {limite}")
    print(f"Seuil de force brute : {config['seuil']}")


def choisir_limite(config: dict) -> None:
    """Demande combien de logs lire par fichier (ou 'tous')."""
    saisie = input("Nombre de logs par fichier (un entier, ou 'tous') : ").strip().lower()
    if saisie == "tous":
        config["limite"] = None
        return
    try:
        nombre = int(saisie)
    except ValueError:
        print("Saisie invalide : entrez un entier ou 'tous'.")
        return
    if nombre < 1:
        print("Le nombre doit etre superieur ou egal a 1.")
        return
    config["limite"] = nombre


def choisir_seuil(config: dict) -> None:
    """Demande le seuil de detection de force brute."""
    saisie = input("Nouveau seuil (default = 5) : ").strip()
    try:
        seuil = int(saisie)
    except ValueError:
        print("Saisie invalide : entrez un entier.")
        return
    if seuil < 1:
        print("Le seuil doit etre superieur ou egal a 1.")
        return
    config["seuil"] = seuil


# ============================================================
# II) LECTURE PARESSEUSE (module 1)
# ============================================================

def lire_logs(fichiers: list[str], limite: int | None, stats: dict) -> Iterator[dict]:
    """Generateur : lit les fichiers un par un et renvoie les logs parses.

    Rien n'est stocke : une ligne est lue, parsee, puis transmise.
    `stats` est mis a jour au fil de la lecture (lignes lues / invalides).
    """
    for nom in fichiers:
        lignes = get_lignes_liste_fichiers([nom])
        if limite is not None:
            lignes = islice(lignes, limite)  # s'arrete apres `limite` lignes
        for ligne in lignes:
            stats["lues"] += 1
            try:
                yield parsing_ligne(ligne)
            except ValueError:
                stats["invalides"] += 1  # ligne mal formee : on la saute


# ============================================================
# III) AFFICHAGE
# ============================================================

def texte_ensemble(ensemble: set | frozenset) -> str:
    """Ensemble trie, sous forme de texte."""
    return ", ".join(sorted(ensemble)) or "aucune"


def afficher_agregation(agregation: dict) -> None:
    """Affiche les resultats du module 3."""
    print("\n--- Module 3 : agregation ---")
    print(f"IP ayant genere des erreurs : {texte_ensemble(agregation['IPS_EN_ERREUR'])}")

    comparaison = agregation["COMPARAISON_BLACKLIST"]
    print(f"IP blacklistees actives     : {texte_ensemble(comparaison['INTERSECTION'])}")
    print(f"IP blacklistees inactives   : {texte_ensemble(comparaison['BLACKLISTEES_INACTIVES'])}")
    print(f"Difference symetrique       : {texte_ensemble(comparaison['DIFFERENCE_SYMETRIQUE'])}")

    print(f"Logs par severite : {agregation['NB_PAR_SEVERITE']}")
    top_users = sorted(agregation["NB_PAR_USER"].items(), key=lambda paire: paire[1], reverse=True)[:5]
    print(f"Top 5 utilisateurs : {top_users}")

    print(f"IP suspectes (force brute) : {texte_ensemble(agregation['FORCE_BRUTE']['SUSPECTES'])}")


def afficher_securite(securite: dict) -> None:
    """Affiche les resultats du module 4."""
    print("\n--- Module 4 : regles de securite ---")
    for resultat in securite["RESULTATS"]:
        etat = "ALERTE" if resultat["alerte"] else "ok"
        details = resultat["details"]
        if isinstance(details, (set, frozenset)):
            details = texte_ensemble(details)
        print(f"[{etat:6}] {resultat['regle']} : {details}")
    print(f"Nombre d'alertes : {securite['NB_ALERTES']}")

    audit = securite["AUDIT"]
    print(f"Audit : {len(audit['GLOBALES'])} variables globales, "
          f"{len(audit['LOCALES'])} locales ({', '.join(audit['LOCALES'])})")


# ============================================================
# IV) PIPELINE COMPLET
# ============================================================

def lancer_analyse(config: dict) -> None:
    """Execute les modules 1 a 4 sur les fichiers choisis."""
    if not config["fichiers"]:
        print("Aucun fichier : utilisez d'abord l'option 1.")
        return

    # Modules 1 et 2 : le generateur est consomme directement par le filtrage
    stats = {"lues": 0, "invalides": 0}
    logs, analyses = traitement_logs(
        lire_logs(config["fichiers"], config["limite"], stats)
    )

    print("\n--- Modules 1 et 2 : lecture et transformation ---")
    print(f"Lignes lues : {stats['lues']}")
    print(f"Lignes mal formees (parsing) : {stats['invalides']}")
    print(f"Logs ecartes par le filtrage : {stats['lues'] - stats['invalides'] - len(logs)}")
    print(f"Logs valides conserves : {len(logs)}")
    print(f"Structures des payloads : {compter_par_champ(analyses, 'TYPE')}")

    if not logs:
        print("Aucun log valide : analyse arretee.")
        return

    # Module 3
    agregation = traitement_agregation(logs, seuil=config["seuil"])
    afficher_agregation(agregation)

    # Module 4 : regles passees en *args, configuration en **kwargs
    securite = apply_security_rules(logs=logs, seuil=config["seuil"], audit=True)
    afficher_securite(securite)

    config["rapport"] = {
        "CONFIG": {
            "FICHIERS": config["fichiers"],
            "LIMITE": config["limite"],
            "SEUIL": config["seuil"],
        },
        "AGREGATION": agregation,
        "SECURITE": securite,
    }


def exporter_dernier_rapport(config: dict) -> None:
    """Ecrit le dernier rapport dans un fichier JSON."""
    if config["rapport"] is None:
        print("Aucun rapport : lancez d'abord une analyse (option 5).")
        return
    exporter_rapport(config["rapport"], FICHIER_RAPPORT)
    print(f"Rapport ecrit dans {FICHIER_RAPPORT}")


# ============================================================
# V) MENU
# ============================================================

# Chaque choix du menu correspond a une fonction (fonctions = objets comme les autres)
ACTIONS: dict[str, Callable[[dict], None]] = {
    "1": ajouter_fichiers,
    "2": afficher_config,
    "3": choisir_limite,
    "4": choisir_seuil,
    "5": lancer_analyse,
    "6": exporter_dernier_rapport,
}


def main() -> None:
    config = nouvelle_config()
    try:
        while True:
            print(MENU)
            choix = input("Votre choix : ").strip()
            if choix == "0":
                break
            action = ACTIONS.get(choix)
            if action is None:
                print("Choix invalide.")
                continue
            action(config)
    except (EOFError, KeyboardInterrupt):
        print()  # sortie propre avec Ctrl+C / Ctrl+D
    print("Au revoir.")


if __name__ == "__main__":
    main()