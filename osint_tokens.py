#!/usr/bin/env python3
"""
OSINT Token System — v1.0
==========================
Verwaltet Einmal-Tokens für das OSINT Investigation Tool.

Verwendung:
  python osint_tokens.py --create --paket basis        # 1 Token erstellen
  python osint_tokens.py --create --paket profi --n 5  # 5 Tokens erstellen
  python osint_tokens.py --list                         # Alle Tokens anzeigen
  python osint_tokens.py --revoke TOKEN123              # Token deaktivieren
  python osint_tokens.py --stats                        # Statistiken

Pakete:
  basis   — CHF 180  — 1 Rapport (Person)
  profi   — CHF 350  — 1 Rapport (Firma)
  abo5    — CHF 700  — 5 Rapporte
  white   — CHF 3000 — 20 Rapporte (White-Label)
"""

import sqlite3, secrets, string, datetime, argparse, os, json, sys

DB_PATH = os.path.join(os.path.dirname(__file__), "osint_tokens.db")

PAKETE = {
    "basis":  {"name": "Basis",       "preis": 180,  "rapporte": 1,  "gueltig_tage": 30},
    "profi":  {"name": "Profi",       "preis": 350,  "rapporte": 1,  "gueltig_tage": 30},
    "abo5":   {"name": "Abo 5",       "preis": 700,  "rapporte": 5,  "gueltig_tage": 90},
    "white":  {"name": "White-Label", "preis": 3000, "rapporte": 20, "gueltig_tage": 365},
}

# ── Datenbank ─────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tokens (
                token           TEXT PRIMARY KEY,
                paket           TEXT NOT NULL,
                rapporte_total  INTEGER NOT NULL DEFAULT 1,
                rapporte_used   INTEGER NOT NULL DEFAULT 0,
                erstellt_am     TEXT NOT NULL,
                gueltig_bis     TEXT NOT NULL,
                verwendet_am    TEXT,
                kunde_info      TEXT,
                stripe_id       TEXT,
                aktiv           INTEGER NOT NULL DEFAULT 1
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS verwendungen (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                token           TEXT NOT NULL,
                zeitpunkt       TEXT NOT NULL,
                ziel_name       TEXT,
                rapport_datei   TEXT,
                FOREIGN KEY (token) REFERENCES tokens(token)
            )
        """)
        conn.commit()

# ── Token-Operationen ─────────────────────────────────────────────────────────

def _gen_token(prefix="OST") -> str:
    """Generiert einen lesbaren Token: OST-XXXX-XXXX-XXXX"""
    chars = string.ascii_uppercase + string.digits
    parts = ["".join(secrets.choice(chars) for _ in range(4)) for _ in range(3)]
    return f"{prefix}-{'-'.join(parts)}"

def create_token(paket: str = "basis", kunde_info: str = "", stripe_id: str = "") -> dict:
    """Erstellt einen neuen Token und gibt ihn zurück."""
    init_db()
    if paket not in PAKETE:
        raise ValueError(f"Unbekanntes Paket: {paket}. Gültig: {list(PAKETE.keys())}")

    p = PAKETE[paket]
    token = _gen_token()
    jetzt = datetime.datetime.now()
    gueltig_bis = jetzt + datetime.timedelta(days=p["gueltig_tage"])

    with get_db() as conn:
        conn.execute("""
            INSERT INTO tokens
            (token, paket, rapporte_total, erstellt_am, gueltig_bis, kunde_info, stripe_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            token, paket, p["rapporte"],
            jetzt.isoformat(), gueltig_bis.isoformat(),
            kunde_info, stripe_id
        ))
        conn.commit()

    return {
        "token": token,
        "paket": p["name"],
        "rapporte": p["rapporte"],
        "gueltig_bis": gueltig_bis.strftime("%d.%m.%Y"),
        "link": f"?token={token}",
    }

def validate_token(token: str) -> dict:
    """
    Prüft ob Token gültig ist.
    Gibt zurück: {"ok": bool, "fehler": str, "info": dict}
    """
    init_db()
    token = token.strip().upper()

    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM tokens WHERE token = ?", (token,)
        ).fetchone()

    if not row:
        return {"ok": False, "fehler": "Token nicht gefunden.", "info": {}}

    if not row["aktiv"]:
        return {"ok": False, "fehler": "Token wurde deaktiviert.", "info": {}}

    gueltig_bis = datetime.datetime.fromisoformat(row["gueltig_bis"])
    if datetime.datetime.now() > gueltig_bis:
        return {
            "ok": False,
            "fehler": f"Token abgelaufen am {gueltig_bis.strftime('%d.%m.%Y')}.",
            "info": {}
        }

    restliche = row["rapporte_total"] - row["rapporte_used"]
    if restliche <= 0:
        return {
            "ok": False,
            "fehler": f"Token bereits vollständig verwendet ({row['rapporte_total']} Rapport/e).",
            "info": {}
        }

    return {
        "ok": True,
        "fehler": "",
        "info": {
            "token": row["token"],
            "paket": row["paket"],
            "rapporte_rest": restliche,
            "rapporte_total": row["rapporte_total"],
            "gueltig_bis": gueltig_bis.strftime("%d.%m.%Y"),
            "kunde_info": row["kunde_info"] or "",
        }
    }

def use_token(token: str, ziel_name: str = "", rapport_datei: str = "") -> bool:
    """Markiert einen Token als verwendet (verbraucht 1 Rapport-Kredit)."""
    init_db()
    token = token.strip().upper()
    jetzt = datetime.datetime.now().isoformat()

    with get_db() as conn:
        conn.execute("""
            UPDATE tokens
            SET rapporte_used = rapporte_used + 1,
                verwendet_am  = ?
            WHERE token = ?
        """, (jetzt, token))
        conn.execute("""
            INSERT INTO verwendungen (token, zeitpunkt, ziel_name, rapport_datei)
            VALUES (?, ?, ?, ?)
        """, (token, jetzt, ziel_name, rapport_datei))
        conn.commit()
    return True

def revoke_token(token: str) -> bool:
    """Deaktiviert einen Token."""
    init_db()
    with get_db() as conn:
        conn.execute("UPDATE tokens SET aktiv = 0 WHERE token = ?", (token.strip().upper(),))
        conn.commit()
    return True

def list_tokens(nur_aktive: bool = False) -> list:
    """Gibt alle Tokens zurück."""
    init_db()
    query = "SELECT * FROM tokens"
    if nur_aktive:
        query += " WHERE aktiv = 1"
    query += " ORDER BY erstellt_am DESC"
    with get_db() as conn:
        return [dict(r) for r in conn.execute(query).fetchall()]

def get_stats() -> dict:
    """Gibt Statistiken zurück."""
    init_db()
    with get_db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM tokens").fetchone()[0]
        aktiv = conn.execute("SELECT COUNT(*) FROM tokens WHERE aktiv=1").fetchone()[0]
        used  = conn.execute("SELECT SUM(rapporte_used) FROM tokens").fetchone()[0] or 0
        umsatz = 0
        for row in conn.execute("SELECT paket, COUNT(*) as n FROM tokens GROUP BY paket").fetchall():
            p = PAKETE.get(row["paket"], {})
            umsatz += p.get("preis", 0) * row["n"]
    return {
        "tokens_total": total,
        "tokens_aktiv": aktiv,
        "rapporte_erstellt": used,
        "umsatz_chf": umsatz,
    }

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="OSINT Token Manager")
    parser.add_argument("--create",  action="store_true", help="Token erstellen")
    parser.add_argument("--paket",   default="basis",     help="Paket: basis/profi/abo5/white")
    parser.add_argument("--n",       type=int, default=1, help="Anzahl Tokens")
    parser.add_argument("--kunde",   default="",          help="Kundeninfo (Name/Email)")
    parser.add_argument("--list",    action="store_true", help="Tokens auflisten")
    parser.add_argument("--aktiv",   action="store_true", help="Nur aktive Tokens")
    parser.add_argument("--revoke",  default="",          help="Token deaktivieren")
    parser.add_argument("--stats",   action="store_true", help="Statistiken anzeigen")
    parser.add_argument("--validate",default="",          help="Token prüfen")
    args = parser.parse_args()

    if args.create:
        for i in range(args.n):
            t = create_token(args.paket, args.kunde)
            p = PAKETE[args.paket]
            print(f"\n✅ Token erstellt #{i+1}")
            print(f"   Token:      {t['token']}")
            print(f"   Paket:      {t['paket']} (CHF {p['preis']})")
            print(f"   Rapporte:   {t['rapporte']}")
            print(f"   Gültig bis: {t['gueltig_bis']}")
            print(f"   Link:       https://dein-tool.app/{t['link']}")

    elif args.list:
        tokens = list_tokens(args.aktiv)
        if not tokens:
            print("Keine Tokens gefunden.")
            return
        print(f"\n{'TOKEN':<20} {'PAKET':<8} {'USED':<6} {'TOTAL':<7} {'BIS':<12} {'AKTIV':<7} {'KUNDE'}")
        print("-" * 80)
        for t in tokens:
            bis = datetime.datetime.fromisoformat(t['gueltig_bis']).strftime("%d.%m.%Y")
            print(f"{t['token']:<20} {t['paket']:<8} {t['rapporte_used']:<6} "
                  f"{t['rapporte_total']:<7} {bis:<12} {'✅' if t['aktiv'] else '❌':<7} "
                  f"{t['kunde_info'] or '-'}")

    elif args.revoke:
        revoke_token(args.revoke)
        print(f"✅ Token {args.revoke} deaktiviert.")

    elif args.stats:
        s = get_stats()
        print("\n📊 OSINT Tool — Statistiken")
        print(f"   Tokens total:      {s['tokens_total']}")
        print(f"   Tokens aktiv:      {s['tokens_aktiv']}")
        print(f"   Rapporte erstellt: {s['rapporte_erstellt']}")
        print(f"   Umsatz (CHF):      {s['umsatz_chf']:,}")

    elif args.validate:
        result = validate_token(args.validate)
        if result["ok"]:
            i = result["info"]
            print(f"\n✅ Token gültig")
            print(f"   Paket:    {i['paket']}")
            print(f"   Restlich: {i['rapporte_rest']} / {i['rapporte_total']} Rapporte")
            print(f"   Gültig bis: {i['gueltig_bis']}")
        else:
            print(f"\n❌ Token ungültig: {result['fehler']}")
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
