"""Module 4 : moteur de regles de securite et audit du contexte.

Idee generale :
- Une "regle" est une simple fonction qui recoit les logs et une
  configuration, et renvoie un petit dictionnaire de resultat.
- `apply_security_rules` recoit autant de regles qu'on veut (*args) et la
  configuration (**kwargs), puis les execute toutes.
- `audit_contexte` utilise globals() et locals() pour lister les variables
  presentes en memoire (audit / debug).
"""

import json
from typing import Callable, Iterable

from mod3.agregation import (
    BLACKLIST_PAR_DEFAUT,
    comparer_ips,
    detecter_force_brute,
    ips_actives,
    ips_en_erreur,
)


# ============================================================
# I) LES REGLES DE SECURITE
# ============================================================
# Toutes les regles ont la meme forme :
#     regle(logs, **config) -> {"regle": nom, "alerte": bool, "details": ...}
# Le `**_` a la fin permet a chaque regle d'ignorer les options de config
# qui ne la concernent pas.


def regle_force_brute(logs : list, seuil : int=5, **_) -> dict:
    resultat = detecter_force_brute(logs, seuil)
    alerte = True

    if len(resultat["SUSPECTES"]) == 0:
        alerte = False
    return{
        "regle": "force_brute",
        "alerte": alerte,
        "details": resultat["SUSPECTES"]
    }

def regle_blacklist(logs: list, blacklist: frozenset = BLACKLIST_PAR_DEFAUT, **_) -> dict:
    comparaison = comparer_ips(ips_actives(logs), blacklist)
    alerte = True

    if len(comparaison["INTERSECTION"]) == 0:
        alerte = False

    return {
        "regle": "blacklist",
        "alerte": bool(comparaison["INTERSECTION"]),
        "details": comparaison["INTERSECTION"],
    }


def regle_ips_en_erreur(logs: list, max_ips_erreur: int = 3, **_) -> dict:
    """Alerte si trop d'IP differentes ont genere des erreurs."""
    ips = ips_en_erreur(logs)
    alerte = True

    if len(ips) > max_ips_erreur:
        alerte = False
    return {
        "regle": "ips_en_erreur",
        "alerte": alerte,
        "details": ips,
    }


# Regles utilisees si l'appelant n'en fournit aucune
REGLES_PAR_DEFAUT = (regle_force_brute, regle_blacklist, regle_ips_en_erreur)


# ============================================================
# II) LE MOTEUR : *args = les regles, **kwargs = la configuration
# ============================================================

def apply_security_rules(*regles: Callable, **kwargs) -> dict:
    """Execute les regles de securite sur les logs.

    Args:
        *regles: fonctions de securite (objets de premiere classe).
            Si aucune n'est donnee, REGLES_PAR_DEFAUT est utilisee.
        **kwargs: configuration dynamique. Cles utilisees :
            logs (Iterable[dict]) : les logs a analyser (obligatoire)
            audit (bool) : si True, ajoute un audit du contexte au resultat
            + toute option propre aux regles (seuil, blacklist, ...)

    Returns:
        dict: {"RESULTATS": [...], "NB_ALERTES": int, ("AUDIT": dict)}

    Raises:
        ValueError: si `logs` n'est pas fourni.
        TypeError: si un des arguments n'est pas une fonction.
    """
    if "logs" not in kwargs:
        raise ValueError("Il faut fournir les logs : apply_security_rules(..., logs=...)")

    # On sort `logs` et `audit` de la config, le reste va aux regles
    logs = list(kwargs.pop("logs"))
    avec_audit = kwargs.pop("audit", False)

    if not regles:
        regles = REGLES_PAR_DEFAUT

    resultats = []
    for regle in regles:
        if not callable(regle):
            raise TypeError(f"{regle!r} n'est pas une fonction")
        try:
            resultats.append(regle(logs, **kwargs))
        except Exception as erreur:  # une regle qui plante ne doit pas bloquer les autres
            resultats.append({
                "regle": regle.__name__,
                "alerte": False,
                "details": f"ERREUR : {erreur}",
            })

    rapport = {
        "RESULTATS": resultats,
        "NB_ALERTES": sum(1 for r in resultats if r["alerte"]),
    }
    if avec_audit:
        # locals() = les variables de CETTE fonction, a cet instant precis
        rapport["AUDIT"] = audit_contexte(locals())
    return rapport


# ============================================================
# III) INTROSPECTION : globals() et locals()
# ============================================================

def _decrire(variables: dict) -> dict:
    """Transforme {nom: valeur} en {nom: "type, apercu"}, sans les noms systeme."""
    description = {}
    for nom, valeur in variables.items():
        if nom.startswith("__"):
            continue  # on ignore __name__, __doc__, etc.
        apercu = repr(valeur)
        if len(apercu) > 60:
            apercu = apercu[:57] + "..."
        description[nom] = f"{type(valeur).__name__} : {apercu}"
    return description


def audit_contexte(contexte_local: dict | None = None) -> dict:
    """Rapport sur les variables chargees en memoire.

    Args:
        contexte_local: le resultat de locals() de la fonction appelante.
            (locals() ne voit que sa propre fonction : c'est donc a
            l'appelant de nous le transmettre.)

    Returns:
        dict: {"GLOBALES": {...}, "LOCALES": {...}}
    """
    variables_locales = locals()  # ici : seulement `contexte_local`, utile pour comprendre
    return {
        "GLOBALES": _decrire(globals()),  # variables de rules.py (imports, fonctions...)
        "LOCALES": _decrire(contexte_local if contexte_local is not None else variables_locales),
    }


def exporter_rapport(rapport: dict, chemin: str) -> None:
    """Ecrit le rapport dans un fichier JSON (les sets sont convertis en listes)."""

    def convertir(objet):
        if isinstance(objet, (set, frozenset)):
            return sorted(objet)
        return str(objet)

    with open(chemin, "w", encoding="utf-8") as fichier:
        json.dump(rapport, fichier, indent=2, ensure_ascii=False, default=convertir)