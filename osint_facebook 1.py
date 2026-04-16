"""
OSINT Facebook-Modul v0.1
Alle legal verfuegbaren Facebook-Recherche-Methoden.

Schicht 1 — Automatisch (Meta Graph API):
  - Oeffentliche Seiten: Infos, Posts, Follower
  - Meta Ad Library: Werbeanzeigen einer Firma/Seite

Schicht 2 — Semi-automatisch (Recover-Seite):
  - E-Mail → Facebook-Konto verknuepft?
  - Telefon → Facebook-Konto verknuepft?

Schicht 3 — Such-Links (manuell):
  - Personensuche, Keyword-Suche, Graph-Suche

Setup:
  1. Meta Developer Account: https://developers.facebook.com
  2. App erstellen → Settings → Basic → App ID + Secret kopieren
  3. App Token generieren (unten erklaert)
  4. Ad Library API: https://www.facebook.com/ads/library/api/

Rechtlicher Hinweis:
  Nur oeffentlich zugaengliche Daten via offizielle Meta APIs.
  Meta Platform Terms einhalten.
  Keine privaten Profile scrapen.
"""

import requests, time, os
from urllib.parse import quote

try:
    from colorama import Fore, Style
except ImportError:
    class _C:
        def __getattr__(self,_): return ""
    Fore = Style = _C()

from osint_core import Finding

# ── API-Konfiguration ─────────────────────────────────────────────────────────
# Token hier eintragen oder als Umgebungsvariable setzen:
#   export FB_APP_TOKEN="dein_app_access_token"
#   export FB_AD_TOKEN="dein_ad_library_token"
#
# App Token generieren:
#   https://developers.facebook.com/tools/explorer/
#   → App auswählen → "Generate Access Token"
#   Oder: https://graph.facebook.com/oauth/access_token?
#         client_id=APP_ID&client_secret=APP_SECRET&grant_type=client_credentials

FB_APP_TOKEN = os.environ.get("FB_APP_TOKEN", "")
FB_AD_TOKEN  = os.environ.get("FB_AD_TOKEN", "")

GRAPH_BASE   = "https://graph.facebook.com/v18.0"
AD_LIB_BASE  = "https://graph.facebook.com/v18.0/ads_archive"

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/120.0.0.0 Safari/537.36"
}

def _label(mod):
    return f"  {Fore.CYAN}[{mod}]{Style.RESET_ALL}"
def _ok(msg=""): print(f"    {Fore.GREEN}[OK]{Style.RESET_ALL} {msg}")
def _warn(msg):  print(f"    {Fore.YELLOW}[HINWEIS]{Style.RESET_ALL} {msg}")
def _err(msg):   print(f"    {Fore.RED}[FEHLER]{Style.RESET_ALL} {msg}")


# ═══════════════════════════════════════════════════════════════════════════════
# SCHICHT 1A — META GRAPH API: Oeffentliche Seiten
# ═══════════════════════════════════════════════════════════════════════════════
def query_fb_page(page_name_or_id: str) -> list:
    """
    Ruft Infos einer oeffentlichen Facebook-Seite ab.
    Benoetigt: FB_APP_TOKEN

    Felder: name, about, description, category, fan_count,
            website, phone, emails, founded, location,
            recent posts (letzte 10)
    """
    findings = []
    if not page_name_or_id:
        return findings

    print(f"{_label('FB Graph API')} Seite: {page_name_or_id} ...")

    if not FB_APP_TOKEN:
        _warn("Kein FB_APP_TOKEN gesetzt — Graph API nicht verfuegbar")
        _warn("Token erstellen: developers.facebook.com/tools/explorer")
        findings.append(Finding(
            "Facebook Seite", "API-Token fehlt",
            page_name_or_id,
            "FB_APP_TOKEN als Umgebungsvariable setzen: "
            "export FB_APP_TOKEN='dein_token' — "
            "Token erstellen: developers.facebook.com/tools/explorer",
            url="https://developers.facebook.com/tools/explorer/"
        ))
        # Fallback: Such-Links
        nq = quote(page_name_or_id)
        findings.append(Finding(
            "Facebook Seite", "Such-Link",
            page_name_or_id,
            "Facebook-Seite manuell suchen",
            url=f"https://www.facebook.com/search/pages?q={nq}"
        ))
        return findings

    try:
        fields = ("name,about,description,category,fan_count,followers_count,"
                  "website,phone,emails,founded,location,verification_status,"
                  "link,username,cover,picture")
        r = requests.get(
            f"{GRAPH_BASE}/{quote(page_name_or_id)}",
            params={"fields": fields, "access_token": FB_APP_TOKEN},
            headers=HEADERS, timeout=12
        )
        if r.status_code == 200:
            d = r.json()

            # Seiten-Hauptinfo
            fan_count  = d.get("fan_count", 0) or d.get("followers_count", 0)
            loc        = d.get("location", {})
            loc_str    = ", ".join(filter(None,[
                loc.get("street",""), loc.get("city",""),
                loc.get("zip",""), loc.get("country","")
            ])) if isinstance(loc, dict) else str(loc)
            emails     = ", ".join(d.get("emails",[]))

            findings.append(Finding(
                "Facebook Seite", "Seiten-Profil",
                d.get("name", page_name_or_id),
                " | ".join(filter(None,[
                    f"Kategorie: {d.get('category','')}",
                    f"Follower: {fan_count:,}",
                    f"Verifiziert: {d.get('verification_status','')}",
                    f"Website: {d.get('website','')}",
                    f"Tel: {d.get('phone','')}",
                    f"E-Mail: {emails}",
                    f"Gegruendet: {d.get('founded','')}",
                    f"Adresse: {loc_str}",
                ])),
                url=d.get("link", f"https://www.facebook.com/{page_name_or_id}")
            ))

            if d.get("about"):
                findings.append(Finding(
                    "Facebook Seite", "Beschreibung",
                    d["about"][:200],
                    "Facebook 'Ueber uns'",
                    url=d.get("link","")
                ))

            # Posts der Seite abrufen
            posts_r = requests.get(
                f"{GRAPH_BASE}/{d.get('id', page_name_or_id)}/posts",
                params={
                    "fields": "message,created_time,story,likes.summary(true),"
                              "comments.summary(true),shares,full_picture,permalink_url",
                    "limit": 10,
                    "access_token": FB_APP_TOKEN
                },
                headers=HEADERS, timeout=12
            )
            if posts_r.status_code == 200:
                posts = posts_r.json().get("data", [])
                for p in posts:
                    msg     = (p.get("message","") or p.get("story",""))[:200]
                    date    = (p.get("created_time","") or "")[:10]
                    likes   = p.get("likes",{}).get("summary",{}).get("total_count",0)
                    comments= p.get("comments",{}).get("summary",{}).get("total_count",0)
                    shares  = p.get("shares",{}).get("count",0)
                    purl    = p.get("permalink_url","")
                    if msg:
                        findings.append(Finding(
                            "Facebook Seite", "Post",
                            msg,
                            f"Datum: {date} | Likes: {likes} | Kommentare: {comments} | Geteilt: {shares}",
                            url=purl
                        ))

            _ok(f"{len(findings)} Seiten-Eintraege (inkl. Posts)")

        elif r.status_code == 400:
            err = r.json().get("error",{})
            _warn(f"Graph API Fehler: {err.get('message','')}")
            findings.append(Finding(
                "Facebook Seite", "Fehler",
                page_name_or_id,
                f"Graph API: {err.get('message','')} — Seite moeglicherweise privat oder nicht gefunden",
                url=f"https://www.facebook.com/{quote(page_name_or_id)}"
            ))
        else:
            raise Exception(f"HTTP {r.status_code}")

    except Exception as e:
        _err(f"Graph API: {e}")
        nq = quote(page_name_or_id)
        findings.append(Finding(
            "Facebook Seite", "Such-Link",
            page_name_or_id,
            "Graph API fehlgeschlagen — manuell pruefen",
            url=f"https://www.facebook.com/search/pages?q={nq}"
        ))

    return findings


# ═══════════════════════════════════════════════════════════════════════════════
# SCHICHT 1B — META AD LIBRARY API: Werbeanzeigen
# ═══════════════════════════════════════════════════════════════════════════════
def query_fb_ads(search_term: str, country: str = "CH") -> list:
    """
    Meta Ad Library API — alle Werbeanzeigen einer Firma/Seite.
    Benoetigt: FB_AD_TOKEN (Identitaetsverifizierung bei Meta noetig)

    Zeigt: Anzeigentext, Laufzeit, Budget-Range, Impressionen,
           Zielgruppe (Alter, Geschlecht, Region)
    """
    findings = []
    if not search_term:
        return findings

    print(f"{_label('FB Ad Library')} {search_term} ...")

    if not FB_AD_TOKEN:
        _warn("Kein FB_AD_TOKEN gesetzt")
        _warn("Ad Library Token: facebook.com/ads/library/api — Identitaet bestaetigen")
        nq = quote(search_term)
        findings += [
            Finding(
                "Facebook Ads", "Ad Library — manuell",
                search_term,
                "Alle Werbeanzeigen dieser Firma/Seite ansehen (kostenlos, kein Login noetig)",
                url=f"https://www.facebook.com/ads/library/?active_status=all&ad_type=all&country={country}&q={nq}&search_type=keyword_unordered"
            ),
            Finding(
                "Facebook Ads", "Ad Library API Setup",
                "Token benoetigt",
                "1. facebook.com/ads/library/api oeffnen  "
                "2. Identitaet bestaetigen (Personalausweis)  "
                "3. Token generieren  "
                "4. Als FB_AD_TOKEN Umgebungsvariable setzen",
                url="https://www.facebook.com/ads/library/api/"
            ),
        ]
        return findings

    try:
        r = requests.get(
            AD_LIB_BASE,
            params={
                "search_terms": search_term,
                "ad_reached_countries": [country],
                "ad_type": "ALL",
                "fields": ("id,ad_creation_time,ad_delivery_stop_time,"
                           "ad_creative_bodies,ad_creative_link_captions,"
                           "ad_creative_link_descriptions,ad_creative_link_titles,"
                           "currency,impressions,spend,"
                           "demographic_distribution,delivery_by_region,"
                           "publisher_platforms,page_name,page_id"),
                "limit": 10,
                "access_token": FB_AD_TOKEN
            },
            headers=HEADERS, timeout=15
        )
        if r.status_code == 200:
            ads = r.json().get("data", [])
            for ad in ads:
                body    = " | ".join((ad.get("ad_creative_bodies") or [])[:2])[:200]
                title   = " | ".join((ad.get("ad_creative_link_titles") or [])[:2])[:100]
                start   = (ad.get("ad_creation_time","") or "")[:10]
                stop    = (ad.get("ad_delivery_stop_time","") or "Aktiv")[:10]
                imp     = ad.get("impressions",{})
                imp_str = f"{imp.get('lower_bound','?')}–{imp.get('upper_bound','?')}" if imp else ""
                spend   = ad.get("spend",{})
                spend_str = f"{spend.get('lower_bound','?')}–{spend.get('upper_bound','?')} {ad.get('currency','')}" if spend else ""
                platforms = ", ".join(ad.get("publisher_platforms",[]))
                page    = ad.get("page_name","")

                ad_text = body or title or "(kein Text)"
                detail  = " | ".join(filter(None,[
                    f"Seite: {page}",
                    f"Laufzeit: {start} bis {stop}",
                    f"Impressionen: {imp_str}",
                    f"Budget: {spend_str}",
                    f"Plattformen: {platforms}",
                ]))
                findings.append(Finding(
                    "Facebook Ads", "Werbeanzeige",
                    ad_text,
                    detail,
                    url=f"https://www.facebook.com/ads/library/?id={ad.get('id','')}"
                ))

            # Demographie-Zusammenfassung
            if ads:
                demo_all = []
                for ad in ads[:3]:
                    for d in (ad.get("demographic_distribution") or [])[:3]:
                        demo_all.append(
                            f"{d.get('age','?')} {d.get('gender','?')}: {float(d.get('percentage',0))*100:.0f}%"
                        )
                if demo_all:
                    findings.append(Finding(
                        "Facebook Ads", "Zielgruppe (Demographie)",
                        " | ".join(demo_all[:8]),
                        "Altersgruppen und Geschlecht der erreichten Personen",
                        url=f"https://www.facebook.com/ads/library/?q={quote(search_term)}"
                    ))

            _ok(f"{len(ads)} Werbeanzeigen gefunden")
        else:
            raise Exception(f"HTTP {r.status_code}: {r.text[:200]}")

    except Exception as e:
        _err(f"Ad Library: {e}")
        nq = quote(search_term)
        findings.append(Finding(
            "Facebook Ads", "Ad Library Link",
            search_term,
            "Werbeanzeigen manuell pruefen",
            url=f"https://www.facebook.com/ads/library/?q={nq}&country={country}"
        ))

    return findings


# ═══════════════════════════════════════════════════════════════════════════════
# SCHICHT 2 — E-MAIL / TELEFON KONTO-VERKNUEPFUNG
# ═══════════════════════════════════════════════════════════════════════════════
def query_fb_email_lookup(email: str = "", telefon: str = "") -> list:
    """
    Prueft ob E-Mail oder Telefon mit einem Facebook-Konto verknuepft ist.
    Methode: Facebook Password Recovery Seite gibt Hinweis zurueck.
    Kein Login noetig, kein API-Token noetig.
    """
    findings = []
    if not email and not telefon:
        return findings

    print(f"{_label('FB Email/Tel Lookup')} {email or telefon} ...")

    # ── E-Mail Lookup ──
    if email:
        eq = quote(email)
        findings += [
            Finding(
                "Facebook E-Mail/Tel", "E-Mail Konto-Check",
                email,
                "Facebook Recover-Seite: Zeigt ob E-Mail mit Facebook-Konto verknuepft ist. "
                "Falls ja: Zeigt ersten/letzten Buchstaben des Namens und Profilfoto.",
                url=f"https://www.facebook.com/login/identify?ctx=recover&email={eq}"
            ),
            Finding(
                "Facebook E-Mail/Tel", "IntelligenceX E-Mail",
                email,
                "E-Mail in Facebook-Datenlecks und oeffentlichen Quellen suchen",
                url=f"https://intelx.io/?s={eq}"
            ),
        ]

    # ── Telefon Lookup ──
    if telefon:
        tel_clean = telefon.replace(" ","").replace("+","00")
        tq = quote(telefon)
        findings += [
            Finding(
                "Facebook E-Mail/Tel", "Telefon Konto-Check",
                telefon,
                "Facebook Recover-Seite mit Telefonnummer: Zeigt ob Konto verknuepft. "
                "Achtung: Facebook setzt Captcha ein bei wiederholten Abfragen.",
                url=f"https://www.facebook.com/login/identify?ctx=recover&email={tq}"
            ),
        ]

    _ok(f"{len(findings)} E-Mail/Tel-Eintraege")
    return findings


# ═══════════════════════════════════════════════════════════════════════════════
# SCHICHT 3 — SUCH-LINKS (manuell)
# ═══════════════════════════════════════════════════════════════════════════════
def query_fb_search_links(name: str = "", email: str = "",
                           username: str = "") -> list:
    """
    Generiert alle relevanten Facebook Such-Links fuer manuelle Recherche.
    Kein Login, kein API noetig.
    """
    findings = []
    q = name or username or ""
    if not q and not email:
        return findings

    print(f"{_label('FB Such-Links')} {q or email} ...")

    nq = quote(q) if q else ""

    if nq:
        links = [
            ("Personensuche",
             f"https://www.facebook.com/search/people?q={nq}",
             "Direkte Personensuche auf Facebook"),
            ("Post-Suche",
             f"https://www.facebook.com/search/posts?q={nq}",
             "Oeffentliche Posts mit diesem Namen"),
            ("SOWsearch",
             f"https://www.sowsearch.info/?q={nq}",
             "Erweiterte Facebook-Suchoberflaehe"),
            ("Who Posted What",
             f"https://whopostedwhat.com/?q={nq}",
             "Facebook Keyword-Suche nach Datum (fuer Journalisten/Rechercheure)"),
            ("StalkFace",
             f"https://stalkface.com/en/",
             "Facebook Profil-Analysetool — Profil-URL eingeben"),
            ("FacebookMatrix",
             f"https://plessas.net/facebookmatrix",
             "Such-Formeln fuer tiefe Facebook-Recherche"),
            ("Search is Back",
             f"https://searchisback.com/?q={nq}",
             "Erweiterte Suche: Ort, Schule, Arbeitgeber, Beziehungsstatus"),
            ("Lookup-id.com",
             f"https://lookup-id.com/",
             "Facebook User-ID aus Profilname ermitteln"),
            ("IntelligenceX FB",
             f"https://intelx.io/tools?tab=facebook",
             "Facebook Graph Search via IntelligenceX"),
            ("Wayback Machine FB",
             f"https://web.archive.org/web/*/facebook.com/{nq}",
             "Archivierte Facebook-Profilversionen"),
        ]
        for lname, url, desc in links:
            findings.append(Finding(
                "Facebook Such-Links", lname, desc,
                f"Suchanfrage: {q}", url=url
            ))

    # Username-spezifische Links
    user = (username or "").lstrip("@")
    if user:
        findings.append(Finding(
            "Facebook Such-Links", "Direktprofil",
            f"facebook.com/{user}",
            "Direktlink zum Facebook-Profil (falls Username bekannt)",
            url=f"https://www.facebook.com/{user}"
        ))

    _ok(f"{len(findings)} Such-Links generiert")
    return findings


# ═══════════════════════════════════════════════════════════════════════════════
# SETUP-ANLEITUNG — wird im Rapport angezeigt wenn kein Token
# ═══════════════════════════════════════════════════════════════════════════════
def fb_setup_anleitung() -> list:
    """Gibt Setup-Hinweise als Findings zurueck wenn kein Token konfiguriert."""
    findings = []
    if not FB_APP_TOKEN or not FB_AD_TOKEN:
        findings.append(Finding(
            "Facebook Setup", "Schritt 1: Developer Account",
            "Meta Developer Account erstellen (gratis)",
            "developers.facebook.com → Registrieren → 'My Apps' → 'Create App'",
            url="https://developers.facebook.com/apps/"
        ))
        findings.append(Finding(
            "Facebook Setup", "Schritt 2: App erstellen",
            "Facebook App fuer API-Zugriff",
            "App Type: 'Business' → App Name: 'OSINT Tool' → "
            "Settings → Basic → App ID + App Secret notieren",
            url="https://developers.facebook.com/apps/"
        ))
        findings.append(Finding(
            "Facebook Setup", "Schritt 3: App Token generieren",
            "Token fuer Graph API",
            "Graph API Explorer oeffnen → App auswaehlen → "
            "'Generate Access Token' → Token kopieren → "
            "Als Umgebungsvariable setzen: export FB_APP_TOKEN='...'",
            url="https://developers.facebook.com/tools/explorer/"
        ))
        findings.append(Finding(
            "Facebook Setup", "Schritt 4: Ad Library Token",
            "Token fuer Werbeanzeigen-Daten",
            "facebook.com/ads/library/api oeffnen → "
            "'Get Started' → Identitaet bestaetigen (Personalausweis) → "
            "Token generieren → export FB_AD_TOKEN='...'",
            url="https://www.facebook.com/ads/library/api/"
        ))
        findings.append(Finding(
            "Facebook Setup", "Schritt 5: Token in Tool eintragen",
            "Umgebungsvariablen setzen",
            "Im Terminal vor dem Start: "
            "export FB_APP_TOKEN='dein_token' && "
            "export FB_AD_TOKEN='dein_ad_token' && "
            "streamlit run osint_app.py",
            url="https://developers.facebook.com/docs/facebook-login/guides/access-tokens"
        ))
    return findings


# ═══════════════════════════════════════════════════════════════════════════════
# HAUPT-FUNKTION
# ═══════════════════════════════════════════════════════════════════════════════
def run_facebook_osint(target) -> list:
    """
    Fuehrt alle Facebook-Recherchen durch.
    Kombiniert alle drei Schichten.
    """
    findings = []
    name     = target.fullname or ""
    email    = target.email or ""
    telefon  = target.telefon or ""
    username = (target.username or "").lstrip("@")
    firma    = target.firma or ""

    if not any([name, email, telefon, username, firma]):
        return findings

    print(f"\n  {Fore.CYAN}{'─'*50}")
    print(f"  FACEBOOK OSINT — {name or firma or email}")
    print(f"  {'─'*50}{Style.RESET_ALL}")

    # Schicht 1A: Graph API — Seiten (Firma oder Username)
    if firma:
        findings += query_fb_page(firma);     time.sleep(0.5)
    if username:
        findings += query_fb_page(username);  time.sleep(0.5)

    # Schicht 1B: Ad Library (Firma oder Name)
    search_ad = firma or name
    if search_ad:
        findings += query_fb_ads(search_ad);  time.sleep(0.5)

    # Schicht 2: E-Mail / Telefon Lookup
    findings += query_fb_email_lookup(email, telefon)

    # Schicht 3: Such-Links
    findings += query_fb_search_links(name, email, username)

    # Setup-Anleitung falls kein Token
    if not FB_APP_TOKEN:
        findings += fb_setup_anleitung()

    total = len(findings)
    auto  = len([f for f in findings if f.modul in ["Facebook Seite","Facebook Ads","Facebook E-Mail/Tel"]])
    print(f"\n  {Fore.GREEN}[OK]{Style.RESET_ALL} Facebook: {total} Eintraege ({auto} automatisch)\n")
    return findings
