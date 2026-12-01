#!/usr/bin/env python3
"""
Générateur de logs.

Usage :
    python generate_logs.py <nombre_de_lignes> <nom_du_fichier>

Exemple :
    python generate_logs.py 1000 app.log

Format de chaque ligne (inchangé) :
    <timestamp ISO UTC ms>Z | <LEVEL 8 car.> | <IP 13 car.> | user_XXXX | <message>

Contraintes issues des notes de projet :
  - Module 1 : lignes lisibles une à une (messages JSON -> dictionnaire).
  - Module 2 : deux formes de messages à distinguer par pattern matching
               (JSON = dictionnaire, ERROR = texte brut).
  - Module 3 : IP qui se répètent (set / defaultdict / opérations & | - ^),
               séquences d'échecs de connexion CONSÉCUTIFS (force brute).
  - Module 4 : IP bloquées ("ip_blocked") pour alimenter le moteur de règles.
"""

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from typing import List, NamedTuple

# --------------------------------------------------------------------------- #
# Paramètres
# --------------------------------------------------------------------------- #

# Seuil X de détection : nombre d'échecs de connexion consécutifs = force brute
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_MAX = 15

# Plage de dates couverte par le fichier (jusqu'à maintenant) : modifiable
SPAN_DAYS = 30

NB_NORMAL_USERS = 40      # utilisateurs légitimes (chacun a son IP fixe)
NB_ATTACKER_IPS = 6       # IP d'attaquants (réutilisées -> doublons pour les set)

LOGIN_METHODS = ["password", "sso", "otp", "token"]
UPLOAD_FILES = [
    "rapport_q3.pdf", "bilan_2026.xlsx", "contrat_client.docx",
    "export_ventes.csv", "presentation.pptx", "archive_logs.zip",
    "backup_db.sql", "factures_oct.pdf",
]
DB_TABLES = ["orders", "users", "payments", "invoices", "sessions", "products"]
TARGETS = ["/admin/config", "/admin/users", "/api/v1/keys", "/internal/debug", "/admin/backup"]
ACTIONS_TAKEN = ["ip_blocked", "ip_blocked", "ip_blocked", "session_terminated", "account_locked"]
SERVICES = ["auth-gateway", "api-gateway", "payment-service", "user-service"]


class Record(NamedTuple):
    level: str
    ip: str
    user: str
    message: str
    gap_ms: float  # délai avant la ligne suivante (ms, ou <0 = relatif)


# --------------------------------------------------------------------------- #
# Pools d'IP / utilisateurs (créés une fois par exécution)
# --------------------------------------------------------------------------- #

def _private_ip() -> str:
    kind = random.choice(["192", "10", "172"])
    if kind == "192":
        return f"192.168.{random.randint(0, 255)}.{random.randint(1, 254)}"
    if kind == "10":
        return f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    return f"172.16.{random.randint(0, 255)}.{random.randint(1, 254)}"


def build_pools():
    ids = random.sample(range(0, 10000), NB_NORMAL_USERS)
    users = {f"user_{i:04d}": _private_ip() for i in ids}  # user -> IP fixe
    attackers = [f"203.0.113.{n}" for n in random.sample(range(1, 255), NB_ATTACKER_IPS)]
    return users, attackers


# --------------------------------------------------------------------------- #
# Messages (structure identique aux exemples, seules les valeurs varient)
# --------------------------------------------------------------------------- #

def msg_login(method: str, success: bool) -> str:
    return json.dumps({
        "action": "login",
        "method": method,
        "success": success,
        "duration_ms": random.randint(20, 900),
    })


def msg_upload() -> str:
    return json.dumps({
        "action": "upload",
        "file": random.choice(UPLOAD_FILES),
        "size_mb": round(random.uniform(45.0, 49.9), 1),
        "warning": "file size close to limit (50 MB)",
    })


def msg_error() -> str:
    return f"Database connection timeout after 30s while executing query on table '{random.choice(DB_TABLES)}'"


def msg_critical(attempts: int, action_taken: str = None) -> str:
    return json.dumps({
        "event": "intrusion_detected",
        "attempts": attempts,
        "target": random.choice(TARGETS),
        "action_taken": action_taken or random.choice(ACTIONS_TAKEN),
        "service": random.choice(SERVICES),
    })


def normal_gap() -> float:
    # Valeur NÉGATIVE = écart relatif (moyenne 1), converti en ms dans
    # generate_logs() pour que les lignes remplissent toute la plage de dates.
    return -random.uniform(0, 2)


def fast_gap() -> int:
    return random.randint(80, 2500)  # tentatives rapprochées (attaque)


# --------------------------------------------------------------------------- #
# Événements (chacun renvoie une ou plusieurs lignes)
# --------------------------------------------------------------------------- #

def ev_login_ok(users, attackers) -> List[Record]:
    user, ip = random.choice(list(users.items()))
    return [Record("INFO", ip, user, msg_login(random.choice(LOGIN_METHODS), True), normal_gap())]


def ev_login_fail_then_ok(users, attackers) -> List[Record]:
    """Un échec isolé, suivi d'une réussite du même utilisateur (faute de frappe)."""
    user, ip = random.choice(list(users.items()))
    method = random.choice(LOGIN_METHODS)
    return [
        Record("INFO", ip, user, msg_login(method, False), random.randint(2000, 15000)),
        Record("INFO", ip, user, msg_login(method, True), normal_gap()),
    ]


def ev_near_miss(users, attackers) -> List[Record]:
    """Quelques échecs consécutifs SOUS le seuil, puis réussite (pas une attaque)."""
    user, ip = random.choice(list(users.items()))
    n_fail = random.randint(2, BRUTE_FORCE_THRESHOLD - 1)
    recs = [Record("INFO", ip, user, msg_login("password", False), random.randint(1500, 8000))
            for _ in range(n_fail)]
    recs.append(Record("INFO", ip, user, msg_login("password", True), normal_gap()))
    return recs


def ev_brute_force(users, attackers) -> List[Record]:
    """Série d'échecs CONSÉCUTIFS (>= seuil) depuis la même IP sur le même compte."""
    ip = random.choice(attackers)
    user = random.choice(list(users.keys()))
    n_fail = random.randint(BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_MAX)
    recs = [Record("INFO", ip, user, msg_login("password", False), fast_gap())
            for _ in range(n_fail)]

    # Parfois le compte est compromis : une réussite termine la série
    if random.random() < 0.3:
        recs.append(Record("INFO", ip, user, msg_login("password", True), fast_gap()))

    # Souvent, le système réagit juste après (IP bloquée)
    if random.random() < 0.7:
        recs.append(Record("CRITICAL", ip, user, msg_critical(n_fail, "ip_blocked"), normal_gap()))
    else:
        last = recs[-1]
        recs[-1] = last._replace(gap_ms=normal_gap())
    return recs


def ev_upload(users, attackers) -> List[Record]:
    user, ip = random.choice(list(users.items()))
    return [Record("WARNING", ip, user, msg_upload(), normal_gap())]


def ev_error(users, attackers) -> List[Record]:
    # IP surtout légitimes, parfois attaquantes (recoupements entre ensembles)
    if random.random() < 0.15:
        ip = random.choice(attackers)
        user = random.choice(list(users.keys()))
    else:
        user, ip = random.choice(list(users.items()))
    return [Record("ERROR", ip, user, msg_error(), normal_gap())]


def ev_critical(users, attackers) -> List[Record]:
    ip = random.choice(attackers)
    user = random.choice(list(users.keys()))
    return [Record("CRITICAL", ip, user, msg_critical(random.randint(10, 500)), normal_gap())]


# (fonction, poids, commence_par_un_échec)
EVENTS = [
    (ev_login_ok,           45, False),
    (ev_login_fail_then_ok,  6, True),
    (ev_near_miss,           3, True),
    (ev_brute_force,         3, True),
    (ev_upload,             12, False),
    (ev_error,              14, False),
    (ev_critical,            2, False),
]


# --------------------------------------------------------------------------- #
# Génération
# --------------------------------------------------------------------------- #

def format_timestamp(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def format_line(dt: datetime, r: Record) -> str:
    return (
        f"{format_timestamp(dt)} | "
        f"{r.level.ljust(8)} | "
        f"{r.ip.ljust(13)} | "
        f"{r.user} | "
        f"{r.message}"
    )


def generate_logs(n_lines: int, filename: str) -> None:
    users, attackers = build_pools()

    now = datetime.now(timezone.utc)
    current = now - timedelta(days=SPAN_DAYS)

    written = 0
    last_is_failure = False  # évite de fusionner deux séries d'échecs

    with open(filename, "w", encoding="utf-8", newline="\n") as f:
        while written < n_lines:
            candidates = [e for e in EVENTS if not (last_is_failure and e[2])]
            funcs = [e[0] for e in candidates]
            weights = [e[1] for e in candidates]
            records = random.choices(funcs, weights=weights)[0](users, attackers)

            for r in records:
                if written >= n_lines:
                    break
                f.write(format_line(min(current, now), r) + "\n")
                written += 1
                if r.gap_ms < 0:  # écart normal : adapté au temps restant
                    remaining_ms = max((now - current).total_seconds() * 1000, 0)
                    gap = -r.gap_ms * remaining_ms / max(n_lines - written + 1, 1)
                else:             # écart court (tentatives rapprochées)
                    gap = r.gap_ms
                current += timedelta(milliseconds=gap)
                last_is_failure = r.level == "INFO" and '"success": false' in r.message


def main() -> None:
    parser = argparse.ArgumentParser(description="Génère un fichier de logs.")
    parser.add_argument("lignes", type=int, help="Nombre de lignes à générer")
    parser.add_argument("fichier", type=str, help="Nom du fichier de sortie")
    args = parser.parse_args()

    if args.lignes < 1:
        parser.error("Le nombre de lignes doit être supérieur ou égal à 1.")

    generate_logs(args.lignes, args.fichier)
    print(f"{args.lignes} lignes générées dans '{args.fichier}'.")


if __name__ == "__main__":
    main()
