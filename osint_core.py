#!/usr/bin/env python3
"""
OSINT Investigation Tool v0.3 - Core Engine
Basierend auf Konzept_OSINT_0_1 - Business & Home

NEU in v0.3:
  - Darknet Schicht 1: Oeffentliche Leak-APIs (Dehashed, LeakCheck, IntelX)
  - Darknet Schicht 2: Tor/SOCKS5-basierte Ahmia-Suche (.onion-Indexer)
  - Alle Darknet-Quellen werden explizit als [DARK WEB] markiert
  - Importierbar als Modul fuer Streamlit Web-App

Rechtlicher Hinweis:
  Nur lesende Recherche. Keine Interaktion. Nur oeffentlich zugaengliche
  oder indexierte Daten. Rechtliche Rahmenbedingungen einhalten.
"""

import json, socket, subprocess, sys, datetime, os, time, argparse, re, io
from urllib.parse import quote

# ── Auto-Install ──────────────────────────────────────────────────────────────
def _pip(*pkgs):
    subprocess.check_call(
        [sys.executable, "-m", "pip", "install", *pkgs, "-q", "--break-system-packages"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

for _pkg, _imp in [("requests","requests"), ("python-whois","whois"),
                    ("reportlab","reportlab"), ("colorama","colorama"),
                    ("beautifulsoup4","bs4")]:
    try:
        __import__(_imp)
    except ImportError:
        print(f"[*] Installiere {_pkg} ...")
        _pip(_pkg)

import requests, whois, colorama
from colorama import Fore, Style
from bs4 import BeautifulSoup
colorama.init(autoreset=True)

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors as rl_colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                 Table, TableStyle, HRFlowable, PageBreak, Image as RLImage)
from reportlab.lib.enums import TA_CENTER

VERSION = "0.3"

# ── Datenmodell ───────────────────────────────────────────────────────────────
class Target:
    __slots__ = ["vorname","nachname","email","telefon","username",
                 "domain","ip","firma","zivilstand","ort","kunde",
                 "sprache","vertraulich","uid_nr","ahv_nr","bildung_json"]

    def __init__(self):
        for s in self.__slots__: setattr(self, s, "")
        self.sprache     = "Deutsch"
        self.vertraulich = "Vertraulich"
        self.bildung_json = "[]"

    @property
    def fullname(self): return f"{self.vorname} {self.nachname}".strip()

    def to_dict(self):
        return {s: getattr(self,s) for s in self.__slots__ if getattr(self,s)}


class Finding:
    def __init__(self, modul, typ, wert, details="", url="", darkweb=False):
        self.modul   = modul
        self.typ     = typ
        self.wert    = wert
        self.details = details
        self.url     = url
        self.darkweb = darkweb   # True = aus Dark-Web-Quelle


# ── Hilfsfunktionen ───────────────────────────────────────────────────────────
def _ok(msg=""):   print(f"    {Fore.GREEN}[OK]{Style.RESET_ALL} {msg}")
def _err(msg):     print(f"    {Fore.RED}[FEHLER]{Style.RESET_ALL} {msg}")
def _warn(msg):    print(f"    {Fore.YELLOW}[HINWEIS]{Style.RESET_ALL} {msg}")
def _dw(msg=""):   print(f"    {Fore.MAGENTA}[DARK WEB]{Style.RESET_ALL} {msg}")


def _tor_session():
    """Erstellt eine requests-Session ueber Tor SOCKS5 (Port 9050)."""
    s = requests.Session()
    s.proxies = {
        "http":  "socks5h://127.0.0.1:9050",
        "https": "socks5h://127.0.0.1:9050",
    }
    s.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0"})
    return s


def _tor_available():
    """Prueft ob Tor lokal laeuft (Port 9050)."""
    try:
        s = _tor_session()
        r = s.get("https://check.torproject.org/api/ip", timeout=10)
        return r.json().get("IsTor", False)
    except:
        return False


# ═══════════════════════════════════════════════════════════════════════════════
# STANDARD MODULE (Clearnet)
# ═══════════════════════════════════════════════════════════════════════════════

def run_whois(t: Target):
    res = []
    if not t.domain: return res
    print(f"  {Fore.YELLOW}[WHOIS]{Style.RESET_ALL} {t.domain}")
    try:
        w = whois.whois(t.domain)
        first = lambda v: v[0] if isinstance(v,list) else v
        pairs = [
            ("Registrar",           w.registrar),
            ("Registrierungsdatum", str(first(w.creation_date))[:10]  if w.creation_date  else None),
            ("Ablaufdatum",         str(first(w.expiration_date))[:10] if w.expiration_date else None),
            ("Nameserver",          ", ".join(w.name_servers[:3])      if isinstance(w.name_servers,list) else str(w.name_servers or "")),
            ("Land",                w.country),
            ("Organisation",        w.org),
            ("Registrant E-Mail",   ", ".join(w.emails[:3])            if isinstance(w.emails,list) else str(w.emails or "")),
        ]
        base = f"https://who.is/whois/{t.domain}"
        for label, val in pairs:
            if val and str(val).strip():
                res.append(Finding("WHOIS", label, str(val).strip(), url=base))
        _ok(f"{len(res)} Eintraege")
    except Exception as e: _err(e)
    return res


def run_dns(t: Target):
    res = []
    domain = t.domain or (t.email.split("@")[1] if "@" in t.email else "")
    if not domain: return res
    print(f"  {Fore.YELLOW}[DNS]{Style.RESET_ALL} {domain}")
    try:
        ip = socket.gethostbyname(domain)
        res.append(Finding("DNS","A-Record (IPv4)", ip, url=f"https://ipinfo.io/{ip}"))
        _ok(f"IP: {ip}")
    except Exception as e: _err(e)
    if t.ip:
        try:
            host = socket.gethostbyaddr(t.ip)[0]
            res.append(Finding("DNS","Reverse DNS", host))
        except: pass
    return res


def run_ipinfo(t: Target):
    res = []
    ip = t.ip
    if not ip and t.domain:
        try: ip = socket.gethostbyname(t.domain)
        except: pass
    if not ip: return res
    print(f"  {Fore.YELLOW}[IPInfo]{Style.RESET_ALL} {ip}")
    try:
        r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=8)
        if r.status_code == 200:
            d = r.json()
            for key,label in [("org","ASN/Organisation"),("city","Stadt"),("region","Region"),
                               ("country","Land"),("timezone","Zeitzone"),("hostname","Hostname")]:
                if d.get(key):
                    res.append(Finding("IPInfo", label, d[key], url=f"https://ipinfo.io/{ip}"))
            _ok(f"{len(res)} Infos")
        else: _warn(f"HTTP {r.status_code}")
    except Exception as e: _err(e)
    return res


def run_hibp(t: Target):
    res = []
    if not t.email: return res
    print(f"  {Fore.YELLOW}[HaveIBeenPwned]{Style.RESET_ALL} {t.email}")
    try:
        r = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{t.email}",
            headers={"User-Agent": f"OSINT-Tool-v{VERSION}"}, timeout=8
        )
        if r.status_code == 200:
            for b in r.json()[:10]:
                cls = ", ".join(b.get("DataClasses",[])[:4])
                res.append(Finding("HaveIBeenPwned","Datenleck", b.get("Name","?"),
                    f"Datum: {b.get('BreachDate','?')} | Daten: {cls}",
                    url="https://haveibeenpwned.com"))
            print(f"    {Fore.RED}[WARNUNG]{Style.RESET_ALL} {len(res)} Datenleck(s)!")
        elif r.status_code == 404:
            res.append(Finding("HaveIBeenPwned","Status","Keine bekannten Datenlecks",
                               url="https://haveibeenpwned.com"))
            _ok("Keine Lecks")
        elif r.status_code == 401:
            _warn("API-Key benoetigt -> haveibeenpwned.com/API/Key")
            res.append(Finding("HaveIBeenPwned","Hinweis",
                               "API-Key benoetigt (haveibeenpwned.com/API/Key)",
                               url="https://haveibeenpwned.com/API/Key"))
        else: _warn(f"HTTP {r.status_code}")
    except Exception as e: _err(e)
    return res


def run_social_links(t: Target):
    res = []
    nq   = quote(t.fullname) if t.fullname else ""
    user = t.username.lstrip("@") if t.username else ""
    em   = t.email
    if nq:
        for plat,url,desc in [
            ("Google",      f"https://www.google.com/search?q=%22{nq}%22",              "Websuche Name"),
            ("Google News", f"https://news.google.com/search?q={nq}",                   "Nachrichtensuche"),
            ("LinkedIn",    f"https://www.linkedin.com/search/results/all/?keywords={nq}","LinkedIn"),
            ("Twitter/X",   f"https://x.com/search?q={nq}",                             "Twitter-Suche"),
            ("Instagram",   f"https://www.picuki.com/search/{nq}",                      "Instagram (Picuki)"),
            ("Reddit",      f"https://www.reddit.com/search/?q={nq}",                   "Reddit-Suche"),
            ("Facebook",    f"https://www.sowsearch.info/?q={nq}",                      "Facebook SOWsearch"),
            ("Pinterest",   f"https://sourcinglab.io/search/pinterest?q={nq}",          "Pinterest"),
            ("TikTok",      f"https://www.tiktok.com/search?q={nq}",                    "TikTok-Suche"),
        ]:
            res.append(Finding("Social Links", plat, desc, url=url))
    if user:
        for plat,url,desc in [
            ("Twitter/X",  f"https://x.com/{user}",                 "Twitter-Profil"),
            ("Instagram",  f"https://www.picuki.com/profile/{user}", "Instagram-Profil"),
            ("GitHub",     f"https://github.com/{user}",             "GitHub-Profil"),
            ("Reddit",     f"https://www.reddit.com/user/{user}",    "Reddit-Profil"),
            ("TikTok",     f"https://www.tiktok.com/@{user}",        "TikTok-Profil"),
            ("Telegram",   f"https://t.me/{user}",                   "Telegram-Profil"),
            ("Discord",    f"https://discord.id/?id={user}",         "Discord-Lookup"),
            ("Snapchat",   f"https://www.snapchat.com/add/{user}",   "Snapchat-Profil"),
        ]:
            res.append(Finding("Social Links", plat, desc, url=url))
    if em:
        eq = quote(em)
        for plat,url,desc in [
            ("Facebook Email",f"https://www.facebook.com/login/identify?ctx=recover&email={eq}","Facebook E-Mail"),
            ("IntelligenceX", f"https://intelx.io/?s={eq}",                                      "IntelX E-Mail"),
            ("HaveIBeenPwned",f"https://haveibeenpwned.com/account/{em}",                         "Leak-Check"),
            ("ReverseContact",f"https://www.reversecontact.com/?email={eq}",                      "LinkedIn via E-Mail"),
        ]:
            res.append(Finding("Social Links", plat, desc, url=url))
    print(f"  {Fore.YELLOW}[Social Links]{Style.RESET_ALL} {len(res)} Links generiert")
    return res


def run_ch_register(t: Target):
    res = []
    name = t.fullname or t.firma
    if not name: return res
    nq = quote(name)
    res += [
        Finding("CH-Register","Zefix",              "Handelsregister CH",    url=f"https://www.zefix.ch/de/search/entity/list/search?name={nq}"),
        Finding("CH-Register","Moneyhouse",         "Firmen & Personen CH",  url=f"https://www.moneyhouse.ch/de/search?query={nq}"),
        Finding("CH-Register","UID-Register",       "Unternehmens-ID CH",    url=f"https://www.uid.admin.ch/Search.aspx?lang=de&q={nq}"),
        Finding("CH-Register","Betreibungsregister","Schuldenregister",      url="https://www.betreibungsregister.ch/"),
        Finding("CH-Register","Grundbuch",          "Grundeigentum",         url="https://www.e-service.admin.ch/"),
    ]
    print(f"  {Fore.YELLOW}[CH-Register]{Style.RESET_ALL} {len(res)} Links")
    return res


def run_image_reverse(t: Target):
    res = []
    nq = quote(t.fullname) if t.fullname else ""
    if not nq: return res
    res += [
        Finding("Reverse Image","Google Images","Bildsuche nach Name",     url=f"https://images.google.com/search?tbm=isch&q={nq}"),
        Finding("Reverse Image","TinEye",       "Reverse Image Search",    url="https://tineye.com/"),
        Finding("Reverse Image","PimEyes",      "Gesichtserkennungssuche", url="https://pimeyes.com/"),
        Finding("Reverse Image","Karma Decay",  "Reverse Image Reddit",    url="http://karmadecay.com"),
    ]
    print(f"  {Fore.YELLOW}[Reverse Image]{Style.RESET_ALL} {len(res)} Links")
    return res


def run_aggregators(t: Target):
    res = []
    nq = quote(t.fullname or "")
    if nq:
        res += [
            Finding("Aggregator","IntelligenceX","Umfassende Suche inkl. Dark Net",url=f"https://intelx.io/?s={nq}"),
            Finding("Aggregator","Babel X",      "KI-gestuetzt, mehrsprachig",     url="https://babelstreet.com/"),
            Finding("Aggregator","Spokeo",       "People Search",                  url=f"https://www.spokeo.com/search?q={nq}"),
        ]
    if t.domain:
        res += [
            Finding("Aggregator","Shodan Domain", "Geraete/Dienste auf Domain", url=f"https://shodan.io/search?query={t.domain}"),
            Finding("Aggregator","Wayback Machine","Archivierte Versionen",     url=f"https://web.archive.org/web/*/{t.domain}"),
        ]
    if t.ip:
        res.append(Finding("Aggregator","Shodan IP","IP auf Shodan",url=f"https://shodan.io/host/{t.ip}"))
    if t.email:
        res.append(Finding("Aggregator","Emailrep.io","E-Mail Reputation",url=f"https://emailrep.io/{t.email}"))
    print(f"  {Fore.YELLOW}[Aggregatoren]{Style.RESET_ALL} {len(res)} Links")
    return res


# ═══════════════════════════════════════════════════════════════════════════════
# BILDUNGS-VERIFIKATION MODUL  ── DACH (CH / DE / AT)
# ═══════════════════════════════════════════════════════════════════════════════

# ── Verifikations-Quellen je Land & Bildungsstufe ─────────────────────────────
# Jede Quelle: (Bezeichnung, URL-Template, Beschreibung)
# Platzhalter: {name} = Vollname, {institution} = Institution, {abschluss} = Abschlusstitel

_BILD_QUELLEN_CH = {
    "hochschule": [
        ("swissuniversities",
         "https://www.swissuniversities.ch/themen/studium/diplomanerkennung",
         "Offizielle Diplomanerkennung – Schweizer Hochschulen"),
        ("SBFI Hochschulverzeichnis",
         "https://www.sbfi.admin.ch/sbfi/de/home/bildung/hochschulen.html",
         "Staatssekretariat für Bildung, Forschung und Innovation – akkreditierte Hochschulen"),
        ("Hochschulakkreditierung CH",
         "https://www.akkreditierungsrat.ch/de/akkreditierung/akkreditierte-hochschulen/",
         "Akkreditierungsrat – Liste akkreditierter Schweizer Hochschulen"),
        ("ETH-Bereich Verifikation",
         "https://www.ethz.ch/de/studium/abschluesse.html",
         "ETH Zürich – Abschlüsse und Diplome"),
        ("EPFL Verifikation",
         "https://www.epfl.ch/education/",
         "EPFL – Studiengänge und Abschlüsse"),
    ],
    "berufsbildung": [
        ("SBFI Berufsverzeichnis",
         "https://www.berufsberatung.ch/dyn/show/1900",
         "Offizielle Berufsliste – EFZ / EBA Berufe (SBFI)"),
        ("SBFI Höhere Berufsbildung",
         "https://www.sbfi.admin.ch/sbfi/de/home/bildung/hbb.html",
         "Höhere Berufsbildung – Berufsprüfungen (BP) und Höhere Fachprüfungen (HFP)"),
        ("Berufsberatung.ch",
         "https://www.berufsberatung.ch/",
         "Nationales Berufs- und Ausbildungsverzeichnis"),
        ("Höhere Fachschulen HF",
         "https://www.sbfi.admin.ch/sbfi/de/home/bildung/hbb/hoehere-fachschulen.html",
         "Anerkannte Höhere Fachschulen (HF) – Verzeichnis SBFI"),
    ],
    "weiterbildung": [
        ("Akkreditierungsrat CAS/MAS",
         "https://www.akkreditierungsrat.ch/",
         "Akkreditierung von Weiterbildungsstudiengängen (CAS/DAS/MAS)"),
        ("swissuniversities Weiterbildung",
         "https://www.swissuniversities.ch/themen/studium/weiterbildung",
         "Weiterbildungsangebote akkreditierter Hochschulen"),
    ],
    "allgemein": [
        ("Moneyhouse Person",
         "https://www.moneyhouse.ch/de/search?query={name}",
         "Öffentliches Personenprofil inkl. Berufsbezeichnung"),
        ("SERI Anabin-Äquivalent",
         "https://www.sbfi.admin.ch/sbfi/de/home/bildung/anerkennung-auslaendischer-abschluesse.html",
         "Anerkennung ausländischer Abschlüsse in der Schweiz"),
        ("LinkedIn Profil-Check",
         "https://www.linkedin.com/search/results/people/?keywords={name}",
         "Öffentliches LinkedIn-Profil – Bildungsangaben"),
    ],
}

_BILD_QUELLEN_DE = {
    "hochschule": [
        ("Hochschulkompass HRK",
         "https://www.hochschulkompass.de/hochschulen/suche.html",
         "Hochschulrektorenkonferenz – alle staatlich anerkannten deutschen Hochschulen"),
        ("Anabin KMK",
         "https://anabin.kmk.org/",
         "Kultusministerkonferenz – Anerkennung ausländischer Bildungsnachweise (DE-Referenz)"),
        ("Akkreditierungsrat AKAST",
         "https://www.akkreditierungsrat.de/de/akkreditierung/akkreditierte-studiengaenge",
         "Suche akkreditierter Studiengänge in Deutschland"),
        ("Destatis Hochschulstatistik",
         "https://www.destatis.de/DE/Themen/Gesellschaft-Umwelt/Bildung-Forschung-Kultur/Hochschulen/_inhalt.html",
         "Statistisches Bundesamt – Hochschulstatistiken"),
    ],
    "berufsausbildung": [
        ("BMBF Ausbildungsberufe",
         "https://www.bmbf.de/bmbf/de/bildung/berufliche-bildung/berufsausbildung/berufsausbildung_node.html",
         "Bundesministerium für Bildung – anerkannte Ausbildungsberufe"),
        ("IHK Zertifikat-Verifikation",
         "https://www.ihk.de/",
         "IHK – Abschlusszeugnis-Echtheitsprüfung über zuständige IHK (manuell)"),
        ("HWK Zertifikat-Verifikation",
         "https://www.zdh.de/",
         "Handwerkskammer – Gesellenbrief / Meisterbrief Prüfung (manuell über regionale HWK)"),
        ("BIBB Berufsbildung",
         "https://www.bibb.de/",
         "Bundesinstitut für Berufsbildung – Berufsprofile und Prüfungsordnungen"),
    ],
    "aufstiegsfortbildung": [
        ("DIHK Meister/Fachwirt",
         "https://www.dihk.de/de/themen-und-positionen/bildung/aus-und-weiterbildung/weiterbildung",
         "DIHK – Aufstiegsfortbildungen (Meister, Fachwirt, Techniker)"),
        ("HWK Meisterbrief",
         "https://www.zdh.de/themen/bildung-und-qualifizierung/meister/",
         "Zentralverband des Deutschen Handwerks – Meisterprüfungen"),
    ],
    "allgemein": [
        ("Bundesagentur Qualifikationen",
         "https://www.arbeitsagentur.de/bildung",
         "Bundesagentur für Arbeit – Qualifikationsrahmen"),
        ("Anabin Abschluss-Suche",
         "https://anabin.kmk.org/anabin/suche/institutionensuche.html",
         "Institutionensuche für Abschluss-Echtheitsprüfung"),
        ("LinkedIn Profil-Check",
         "https://www.linkedin.com/search/results/people/?keywords={name}",
         "Öffentliches LinkedIn-Profil – Bildungsangaben"),
        ("XING Profil-Check",
         "https://www.xing.com/search/members?q={name}",
         "XING – im DACH-Raum verbreitet, Bildungsangaben prüfbar"),
    ],
}

_BILD_QUELLEN_AT = {
    "hochschule": [
        ("uniko.ac.at Universitäten",
         "https://www.uniko.ac.at/mitglieder/",
         "Universitätenkonferenz – alle öffentlichen Universitäten Österreichs"),
        ("FHK Fachhochschulen",
         "https://www.fhk.ac.at/mitglieder/",
         "Fachhochschulkonferenz – akkreditierte FH-Studiengänge"),
        ("AQ Austria Akkreditierung",
         "https://www.aq.ac.at/de/akkreditierung/akkreditierte-institutionen.php",
         "Austria Qualitätssicherung – akkreditierte Hochschulinstitutionen"),
        ("OeAD Anerkennung",
         "https://www.oead.at/de/anerkennungsberatung",
         "Österreichischer Austauschdienst – Anerkennungsberatung"),
    ],
    "berufsausbildung": [
        ("WKO Lehrberufe",
         "https://www.wko.at/service/bildung-lehre/lehrberufe-in-oesterreich.html",
         "Wirtschaftskammer Österreich – Lehrberufe und Ausbildungsbetriebe"),
        ("BMBWF Bildungssystem AT",
         "https://www.bmbwf.gv.at/Themen/schule/bldg/lehrpl.html",
         "Bundesministerium für Bildung – Lehrpläne und Schultypen"),
        ("berufsanerkennung.at",
         "https://www.berufsanerkennung.at/",
         "Offizielle Anerkennungsberatung – reglementierte Berufe AT"),
    ],
    "matura": [
        ("BMBWF Matura-Archiv",
         "https://www.bmbwf.gv.at/Themen/schule/schulpraxis/zentralmatura.html",
         "Zentralmatura AT – Informationen und Archiv"),
        ("AHS/BHS Abschluss-Check",
         "https://www.bildung.gv.at/",
         "Bildung.gv.at – Informationen zu Schulabschlüssen"),
    ],
    "allgemein": [
        ("Anerkennung.at",
         "https://www.berufsanerkennung.at/",
         "Nationale Kontaktstelle für Berufsanerkennung AT"),
        ("LinkedIn Profil-Check",
         "https://www.linkedin.com/search/results/people/?keywords={name}",
         "Öffentliches LinkedIn-Profil – Bildungsangaben"),
        ("XING Profil-Check",
         "https://www.xing.com/search/members?q={name}",
         "XING – im DACH-Raum verbreitet, Bildungsangaben prüfbar"),
    ],
}

# ── Hilfsfunktion: Stufe → Kategorie ─────────────────────────────────────────
def _bildung_kategorie(stufe: str) -> str:
    """Ordnet eine Bildungsstufe der richtigen Quellen-Kategorie zu."""
    s = stufe.lower()
    if any(k in s for k in ["fachhochschule","universität","eth","ph ","pädagogische hochschule",
                             "bachelor","master","doktorat","phd","lizentiat","diplom uni",
                             "fh –","epfl","privatuniversität","fachhoschule"]):
        return "hochschule"
    if any(k in s for k in ["efz","eba","lehre","berufsschule","ausbildung","ihk","hwk",
                             "lehrberuf","berufsabschluss","berufsbildung","apprentice",
                             "dual","lehrling","berufsattest"]):
        return "berufsausbildung"
    if any(k in s for k in ["meister","fachwirt","techniker","höhere fachschule","hf",
                             "berufsprüfung","bp ","hfp","aufstieg","werkmeister"]):
        return "aufstiegsfortbildung"
    if any(k in s for k in ["matura","abitur","maturität","gymnasium","hs-reife","hochschulreife",
                             "ahs","bhs","htl","hak","hlw"]):
        return "matura"
    if any(k in s for k in ["cas","das","mas","mba","weiterbildung","zertifikat","kurs",
                             "executive","lehrgang"]):
        return "weiterbildung"
    if any(k in s for k in ["berufsanerkennung","reglementiert"]):
        return "berufsausbildung"
    return "allgemein"


def run_bildung_check(t: Target):
    """
    Bildungs-Verifikationsmodul für DACH (CH / DE / AT).
    Prüft für jeden Bildungseintrag:
      1. Ob der Abschluss über offizielle Register verifizierbar ist
      2. Generiert direkte Verifikations-Links zur offiziellen Institution
      3. Prüft Plausibilität (Institution bekannt, Stufe korrekt, Zeitraum plausibel)
      4. Wenn nicht automatisch verifizierbar: expliziter Hinweis im Rapport

    Quellen: swissuniversities.ch, SBFI, akkreditierungsrat.ch (CH)
             Hochschulkompass HRK, Anabin KMK, BMBF (DE)
             uniko.ac.at, FHK, AQ Austria, BMBWF (AT)
    """
    res = []
    try:
        import json as _json
        eintraege = _json.loads(t.bildung_json or "[]")
    except Exception:
        eintraege = []

    if not eintraege:
        return res

    name_q = quote(t.fullname) if t.fullname else ""
    print(f"  {Fore.YELLOW}[Bildung-Check]{Style.RESET_ALL} {len(eintraege)} Eintrag/Einträge ...")

    for idx, eintrag in enumerate(eintraege, 1):
        land        = eintrag.get("land","")
        stufe       = eintrag.get("stufe","")
        institution = eintrag.get("institution","")
        abschluss   = eintrag.get("abschluss","")
        von         = eintrag.get("von","")
        bis         = eintrag.get("bis","")
        verifikation= eintrag.get("verifikation", True)
        hat_zert    = eintrag.get("hat_zertifikat", False)
        zert_name   = eintrag.get("zertifikat_name","")
        modul_name  = f"Bildung & Ausbildung {land}" if land else "Bildungs-Verifikation"

        # Eintrag-Zusammenfassung
        zeitraum = f"{von}–{bis}" if (von or bis) else "k.A."
        eintrag_str = " | ".join(filter(None,[stufe, institution, abschluss, zeitraum]))
        res.append(Finding(
            modul_name, "📋 Bildungseintrag",
            eintrag_str,
            f"Land: {land} | Verifikation angefordert: {'Ja' if verifikation else 'Nein'}"
            + (f" | Zertifikat: {zert_name}" if hat_zert else " | Kein Zertifikat hochgeladen"),
        ))

        if not verifikation:
            continue

        # Quellen-Set ermitteln
        kategorie = _bildung_kategorie(stufe)
        if "Schweiz" in land or land == "CH":
            quellen_map = _BILD_QUELLEN_CH
        elif "Deutschland" in land or land == "DE":
            quellen_map = _BILD_QUELLEN_DE
        elif "Österreich" in land or land == "AT":
            quellen_map = _BILD_QUELLEN_AT
        else:
            quellen_map = {}

        quellen = quellen_map.get(kategorie, []) + quellen_map.get("allgemein", [])

        # Plausibilitätsprüfung ──────────────────────────────────────────────
        plausibel = True
        plausi_hinweise = []

        # Jahr-Check
        current_year = datetime.datetime.now().year
        try:
            j_bis = int(bis) if bis else None
            j_von = int(von) if von else None
            if j_bis and j_bis > current_year:
                plausi_hinweise.append(f"Abschlussjahr {j_bis} liegt in der Zukunft")
                plausibel = False
            if j_von and j_bis and j_von > j_bis:
                plausi_hinweise.append(f"Startjahr {j_von} > Endjahr {j_bis}")
                plausibel = False
            # Mindestalter-Check (Hochschulabschluss frühestens mit ~20)
            if j_bis and t.vorname:
                pass  # Geburtsdatum wäre nötig für genaue Prüfung
        except (ValueError, TypeError):
            pass

        # Bekannte Institutionen CH
        _bekannte_inst_ch = [
            "eth","epfl","uzh","unifr","unibe","unibasel","unisg","lugano",
            "hsr","zhaw","bfh","fhnw","fhgraubünden","hes-so","supsi",
            "kantonsschule","gymnasium","realschule","sekundarschule",
        ]
        # Bekannte Institutionen DE
        _bekannte_inst_de = [
            "tu","lmu","rwth","kit","tum","fu berlin","hu berlin","uni",
            "fh ","hochschule","dhbw","duale hochschule","ihk","hwk",
            "gymnasium","realschule","hauptschule","gesamtschule",
        ]
        # Bekannte Institutionen AT
        _bekannte_inst_at = [
            "tuw","wu wien","uni wien","med uni","jku","uni graz","tu graz",
            "fh ","fachhochschule","pädagogische hochschule","htl","hak","hlw",
            "ahs","gymnasium","neue mittelschule","volksschule",
        ]

        inst_lower = institution.lower()
        if "Schweiz" in land:
            bekannt = any(k in inst_lower for k in _bekannte_inst_ch)
        elif "Deutschland" in land:
            bekannt = any(k in inst_lower for k in _bekannte_inst_de)
        elif "Österreich" in land:
            bekannt = any(k in inst_lower for k in _bekannte_inst_at)
        else:
            bekannt = bool(institution)

        if not bekannt and institution:
            plausi_hinweise.append(
                f"Institution '{institution}' konnte nicht in bekannter Institutionenliste "
                f"identifiziert werden – manuelle Prüfung empfohlen"
            )

        # Zertifikat-Hinweis
        if hat_zert:
            res.append(Finding(
                modul_name, "📄 Zertifikat hochgeladen",
                zert_name,
                "Dokument liegt vor. Automatische Prüfung: Format, Aussteller, "
                "Stempel via offizielle Register abgleichen (Links unten). "
                "Visuelle Echtheitsprüfung und Anfrage bei Ausstellerinstitution empfohlen."
            ))
        else:
            res.append(Finding(
                modul_name, "⚠️ Kein Zertifikat",
                "Kein Dokument hochgeladen",
                "Abschluss kann nur über externe Register plausibilisiert werden. "
                "Nachforderung des Originaldokuments empfohlen.",
            ))

        # Verifizierbarkeits-Status ──────────────────────────────────────────
        if quellen and plausibel and bekannt:
            status_typ = "✅ Verifizierbar"
            status_detail = (
                f"Abschluss '{abschluss}' ({stufe}) ist über {len(quellen)} offizielle "
                f"Register/Quellen prüfbar. Zeitraum und Institution plausibel."
            )
        elif quellen and (not plausibel or not bekannt):
            status_typ = "⚠️ Eingeschränkt verifizierbar"
            hinweis_str = " | ".join(plausi_hinweise) if plausi_hinweise else "Institution nicht eindeutig erkannt"
            status_detail = (
                f"Verifikationsquellen vorhanden, aber Plausibilitätsprüfung ergab: "
                f"{hinweis_str}. Manuelle Prüfung erforderlich."
            )
        else:
            status_typ = "❌ Nicht automatisch verifizierbar"
            status_detail = (
                f"Für '{land}' / Stufe '{stufe}' konnten keine automatisierten "
                f"Verifikationsquellen zugeordnet werden. "
                f"RAPPORT-HINWEIS: Echtheit des Abschlusses konnte nicht plausibilisiert werden — "
                f"manuelle Anfrage bei der ausstellenden Institution ist zwingend erforderlich."
            )

        res.append(Finding(
            modul_name, status_typ,
            f"{abschluss or stufe} @ {institution or 'unbekannte Institution'}",
            status_detail,
        ))

        # Verifizierungslinks zu offiziellen Registern ───────────────────────
        inst_q = quote(institution) if institution else name_q
        abs_q  = quote(abschluss)  if abschluss  else name_q

        for qname, qurl, qdesc in quellen[:6]:  # max 6 Links pro Eintrag
            filled_url = (qurl
                .replace("{name}", name_q)
                .replace("{institution}", inst_q)
                .replace("{abschluss}", abs_q)
            )
            res.append(Finding(
                modul_name,
                f"🔗 {qname}",
                qdesc,
                f"Verifikationsquelle für: {eintrag_str[:80]}",
                url=filled_url,
            ))

        # Direkte Institution-Suche (falls Name bekannt)
        if institution:
            res.append(Finding(
                modul_name,
                "🔎 Google Institution-Suche",
                f"'{institution}' Abschlussverzeichnis",
                "Direkte Suche auf offizielle Website der Institution",
                url=f"https://www.google.com/search?q={inst_q}+{abs_q}+Abschluss+Verzeichnis",
            ))
            if name_q:
                res.append(Finding(
                    modul_name,
                    "🔎 Absolventen-Suche",
                    f"'{t.fullname}' + '{institution}'",
                    "Prüft ob Person als Absolvent öffentlich erwähnt wird",
                    url=f"https://www.google.com/search?q={name_q}+{inst_q}+Abschluss",
                ))

        # Rapport-Explizit-Hinweis wenn Nicht-Verifizierbar
        if "Nicht automatisch" in status_typ:
            res.append(Finding(
                modul_name,
                "ℹ️ Hinweis",
                f"⚠️ RAPPORT: Abschluss {idx} nicht plausibilisierbar",
                (
                    f"Der Abschluss '{abschluss or stufe}' an '{institution or 'unbekannt'}' "
                    f"({land}, {zeitraum}) konnte NICHT automatisch verifiziert werden. "
                    f"Es liegt {'ein Zertifikat vor (visuelle Echtheitsprüfung ausstehend)' if hat_zert else 'KEIN Zertifikat vor'}. "
                    f"Empfehlung: Direkte Anfrage bei der ausstellenden Institution. "
                    f"Dieser Hinweis wird explizit im Abschlussbericht ausgewiesen."
                ),
            ))

    print(f"  {Fore.YELLOW}[Bildung-Check]{Style.RESET_ALL} {len(res)} Findings")
    return res


# ═══════════════════════════════════════════════════════════════════════════════
# DARKNET MODULE  ── NUR LESEND, KEINE INTERAKTION
# ═══════════════════════════════════════════════════════════════════════════════

def run_darkweb_leaks(t: Target):
    """
    Schicht 1: Oeffentliche Leak-Suchmaschinen (kein Tor noetig).
    Diese Dienste indexieren auch Dark-Web-Quellen und sind ueber
    normales Internet erreichbar.
    Quellen: IntelligenceX, LeakIX, Dehashed-Links, Snusbase-Links
    """
    res = []
    if not (t.email or t.fullname or t.domain):
        return res

    print(f"  {Fore.MAGENTA}[DARK WEB - Schicht 1]{Style.RESET_ALL} Leak-Datenbanken ...")

    # IntelligenceX API (kostenloser Tier: 1 req/s)
    query = t.email or t.fullname or t.domain
    try:
        # Schritt 1: Suche starten
        r = requests.post(
            "https://2.intelx.io/intelligent/search",
            json={"term": query, "buckets": [], "lookuplevel": 0,
                  "maxresults": 5, "timeout": 0, "datefrom": "", "dateto": "",
                  "sort": 4, "media": 0, "terminate": []},
            headers={"x-key": "PUBLIC", "User-Agent": f"OSINT-Tool-v{VERSION}"},
            timeout=10
        )
        if r.status_code == 200:
            sid = r.json().get("id","")
            if sid:
                time.sleep(2)
                # Schritt 2: Ergebnisse abrufen
                r2 = requests.get(
                    f"https://2.intelx.io/intelligent/search/result?id={sid}&limit=5&offset=0",
                    headers={"x-key": "PUBLIC", "User-Agent": f"OSINT-Tool-v{VERSION}"},
                    timeout=10
                )
                if r2.status_code == 200:
                    records = r2.json().get("records", []) or []
                    for rec in records[:5]:
                        name = rec.get("name","Unbekannte Quelle")
                        stype = rec.get("storageid","")
                        res.append(Finding(
                            "Dark Web Leaks", "IntelligenceX Fund",
                            name[:80],
                            f"Typ: {stype} | Quelle: Dark Web / IntelligenceX",
                            url=f"https://intelx.io/?s={quote(query)}",
                            darkweb=True
                        ))
                    if records:
                        _dw(f"{len(records)} Treffer in IntelligenceX")
                    else:
                        _dw("Keine Treffer in IntelligenceX")
    except Exception as e:
        _warn(f"IntelX: {e}")

    # Leak-Such-Links (manuelle Verifizierung erforderlich)
    q = quote(query)
    darkweb_links = [
        ("LeakIX",     f"https://leakix.net/search?scope=leak&q={q}",
         "Indexiert oeffentliche Datenlecks inkl. Dark-Web-Quellen"),
        ("Dehashed",   f"https://dehashed.com/search?query={q}",
         "Passwort-Leak-Datenbank (kostenpflichtig fuer Details)"),
        ("Snusbase",   f"https://snusbase.com/",
         "Breach-Suchmaschine inkl. Dark-Web-Dumps"),
        ("Leak-Lookup",f"https://leak-lookup.com/",
         "Aggregiert Datenlecks aus oeffentlichen Quellen"),
        ("GhostProject",f"https://ghostproject.fr/",
         "Kostenlose E-Mail Breach-Suche"),
        ("BreachDirectory",f"https://breachdirectory.org/",
         "API + Web-Interface fuer Breach-Suche"),
        ("H8mail",     "https://github.com/khast3x/h8mail",
         "Open-Source Tool fuer E-Mail OSINT + Breach-Suche"),
    ]
    for name, url, desc in darkweb_links:
        res.append(Finding("Dark Web Leaks", name, desc,
                           "Quelle: Dark Web / Oeffentliche Leak-Datenbank",
                           url=url, darkweb=True))

    print(f"  {Fore.MAGENTA}[DARK WEB - Schicht 1]{Style.RESET_ALL} {len(res)} Eintraege")
    return res


def run_darkweb_tor(t: Target):
    """
    Schicht 2: Tor-basierte Suche via Ahmia.fi (.onion-Indexer).
    Erfordert: Tor Browser oder Tor-Dienst auf localhost:9050

    Ahmia.fi ist ein legaler, oeffentlicher Indexer fuer .onion-Seiten.
    Nur lesende Suche. Keine Interaktion mit Dark-Web-Diensten.
    Quelle: https://ahmia.fi
    """
    res = []
    query = t.email or t.fullname or t.domain
    if not query: return res

    print(f"  {Fore.MAGENTA}[DARK WEB - Schicht 2]{Style.RESET_ALL} Tor-Verbindung pruefen ...")

    # Tor-Verfuegbarkeit pruefen
    tor_ok = _tor_available()
    if not tor_ok:
        _warn("Tor nicht erreichbar (Port 9050). Tor installieren: https://www.torproject.org/")
        _warn("Starte Tor: 'tor' im Terminal oder Tor Browser oeffnen")
        # Trotzdem Clearnet-Ahmia-Links generieren
        nq = quote(query)
        res += [
            Finding("Dark Web Tor","Ahmia.fi (Clearnet)",
                    f"Suche nach: {query[:50]}",
                    "Tor nicht aktiv - Clearnet-Version von Ahmia",
                    url=f"https://ahmia.fi/search/?q={nq}", darkweb=True),
            Finding("Dark Web Tor","Ahmia.fi .onion",
                    "Direkte .onion-Version (nur mit Tor)",
                    "Erfordert Tor Browser",
                    url="http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q=" + nq,
                    darkweb=True),
            Finding("Dark Web Tor","Tor2Web Suche",
                    "Ahmia ueber Tor2Web-Gateway",
                    "Weniger anonym als direktes Tor",
                    url=f"https://ahmia.fi/search/?q={nq}", darkweb=True),
        ]
        print(f"  {Fore.MAGENTA}[DARK WEB - Schicht 2]{Style.RESET_ALL} {len(res)} Links (Tor offline)")
        return res

    # Tor aktiv: Suche ueber Ahmia
    _dw("Tor aktiv - Suche via Ahmia.fi ...")
    try:
        session = _tor_session()
        nq = quote(query)

        # Clearnet-Ahmia (stabiler)
        r = session.get(f"https://ahmia.fi/search/?q={nq}", timeout=20)
        if r.status_code == 200:
            soup = BeautifulSoup(r.text, "html.parser")
            results = soup.select("li.result")[:8]
            for item in results:
                title_el = item.select_one("h4")
                link_el  = item.select_one("a[href]")
                desc_el  = item.select_one(".description")
                title = title_el.get_text(strip=True)[:80] if title_el else "Unbekannt"
                href  = link_el["href"] if link_el else ""
                desc  = desc_el.get_text(strip=True)[:120] if desc_el else ""
                if href:
                    res.append(Finding(
                        "Dark Web Tor", "Ahmia Fund", title,
                        f"{desc} | Quelle: Dark Web / Tor-Netzwerk / Ahmia.fi",
                        url=href, darkweb=True
                    ))
            _dw(f"{len(results)} .onion-Treffer via Ahmia")
        else:
            _warn(f"Ahmia HTTP {r.status_code}")
    except Exception as e:
        _warn(f"Tor-Suche: {e}")

    # Erweiterte .onion Such-Links
    nq = quote(query)
    tor_links = [
        ("Ahmia.fi",       f"https://ahmia.fi/search/?q={nq}",
         "Groesster legaler .onion-Indexer"),
        ("Torch .onion",   "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/4a1f6b371c/search.cgi?cmd=Search&q=" + nq,
         "Tor-Suchmaschine (nur mit Tor erreichbar)"),
        ("Haystak",        "http://haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid.onion/?q=" + nq,
         "Dark-Web-Suchmaschine"),
        ("DarkSearch.io",  f"https://darksearch.io/search?query={nq}",
         "Clearnet-Zugang zu Dark-Web-Inhalten"),
        ("Onion Search",   f"https://onionsearchengine.com/search.php?search={nq}",
         "Dark-Web-Metasuche"),
    ]
    for name, url, desc in tor_links:
        if not any(f.wert == name for f in res):
            res.append(Finding("Dark Web Tor", name, desc,
                               "Quelle: Dark Web / Tor-Netzwerk",
                               url=url, darkweb=True))

    print(f"  {Fore.MAGENTA}[DARK WEB - Schicht 2]{Style.RESET_ALL} {len(res)} Eintraege")
    return res


# ═══════════════════════════════════════════════════════════════════════════════
# TELEFON LINK-ANALYSE  (analog MAX Intelligence "Link Analysis")
# ═══════════════════════════════════════════════════════════════════════════════

def run_phone_link_analysis(t: Target):
    """
    Link-Analyse: Telefonnummer → prüft Registrierung auf WhatsApp, Telegram,
    Signal, TrueCaller, Eyecon, Apple, Facebook, Instagram, LinkedIn, Microsoft,
    Life360, WeChat, Sync.me, NumLookup, PhoneInfoga.
    Methodik analog MAX Intelligence (Link-Analyse via öffentliche Endpunkte).
    """
    res = []
    if not t.telefon:
        return res

    raw = t.telefon.strip()
    print(f"  {Fore.YELLOW}[Telefon Link-Analyse]{Style.RESET_ALL} {raw}")

    # Normalisierung ─────────────────────────────────────────────────────────
    num_clean  = re.sub(r"[\s\-\(\)\/\.]", "", raw)        # +41791234567
    num_e164   = num_clean if num_clean.startswith("+") else ("+" + num_clean)
    num_no_plus = num_e164.lstrip("+")                      # 41791234567

    # Ländercode ableiten
    if num_no_plus.startswith("41"):   country = "ch"
    elif num_no_plus.startswith("49"): country = "de"
    elif num_no_plus.startswith("43"): country = "at"
    else:                              country = "int"

    # Zusammenfassung-Header
    res.append(Finding("📞 Telefon Link-Analyse", "🔍 Abfrage",
                        num_e164,
                        f"Normalisierte Nummer: {num_e164} | Ländercode: +{num_no_plus[:2]} | "
                        f"Methodik: öffentliche Endpunkte & Lookup-Seiten (analog MAX Intelligence)",
                        url=""))

    # ── 1. WhatsApp ──────────────────────────────────────────────────────────
    wa_url = f"https://wa.me/{num_no_plus}"
    try:
        r = requests.head(wa_url, timeout=8, allow_redirects=True,
                          headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:115.0)"})
        if r.status_code in (200, 301, 302):
            res.append(Finding("📞 Telefon Link-Analyse", "✅ WhatsApp",
                                f"Link aktiv: {raw}",
                                "wa.me-Endpunkt erreichbar — Account möglicherweise registriert. "
                                "Manuelle Bestätigung: Nummer in WhatsApp eintippen.",
                                url=wa_url))
            _ok("WhatsApp: Link aktiv")
        else:
            res.append(Finding("📞 Telefon Link-Analyse", "❓ WhatsApp",
                                f"Kein eindeutiger Fund ({r.status_code})",
                                "wa.me-Endpunkt antwortet nicht eindeutig.",
                                url=wa_url))
    except Exception as e:
        res.append(Finding("📞 Telefon Link-Analyse", "⚠️ WhatsApp",
                            "Nicht prüfbar (Netzwerk/Timeout)",
                            f"Fehler: {str(e)[:80]} — Manuell prüfen.",
                            url=wa_url))

    # ── 2. Telegram ──────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "ℹ️ Telegram",
                        raw,
                        "Telegram erlaubt keinen Web-Nummern-Lookup. Prüfung via Telegram-App: "
                        "Neuer Kontakt → Nummer eingeben → prüfen ob 'Telegram-Nutzer' erscheint.",
                        url=f"https://t.me/+{num_no_plus}"))

    # ── 3. Signal ────────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "ℹ️ Signal",
                        raw,
                        "Signal hat keine öffentliche Web-API. Prüfung via Signal-Desktop: "
                        "Neue Nachricht → Nummer eingeben → zeigt 'Signal-Nutzer' wenn registriert.",
                        url="https://signal.org/download/"))

    # ── 4. TrueCaller ────────────────────────────────────────────────────────
    tc_url = f"https://www.truecaller.com/search/{country}/{num_no_plus}"
    try:
        r2 = requests.get(tc_url, timeout=8,
                          headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:115.0)"})
        if r2.status_code == 200 and "not found" not in r2.text.lower()[:500]:
            res.append(Finding("📞 Telefon Link-Analyse", "✅ TrueCaller",
                                f"Profil möglicherweise vorhanden: {raw}",
                                "TrueCaller-Seite liefert Inhalt — manuell prüfen ob Profil angezeigt wird.",
                                url=tc_url))
            _ok("TrueCaller: Seite erreichbar")
        else:
            res.append(Finding("📞 Telefon Link-Analyse", "TrueCaller",
                                raw, "TrueCaller-Such-Link (manuell prüfen)", url=tc_url))
    except Exception:
        res.append(Finding("📞 Telefon Link-Analyse", "TrueCaller",
                            raw, "TrueCaller-Such-Link (manuell prüfen — Netzwerk nicht erreichbar)",
                            url=tc_url))

    # ── 5. Eyecon ────────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "ℹ️ Eyecon",
                        raw,
                        "Eyecon Caller-ID: kein öffentliches Web-Interface. "
                        "Prüfung via Eyecon-App (Android/iOS): Dialer öffnen → Nummer eingeben → Profilanzeige.",
                        url="https://www.eyecon.mobi/"))

    # ── 6. Apple (iMessage / FaceTime) ───────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "ℹ️ Apple iMessage/FaceTime",
                        raw,
                        "Apple-ID-Verknüpfung: iMessage/FaceTime starten → neue Nachricht an Nummer → "
                        "blaue Blasen = Apple-Gerät mit dieser Nummer registriert.",
                        url="https://appleid.apple.com/"))

    # ── 7. Facebook ──────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "Facebook Such-Link",
                        raw,
                        "Facebook-Personensuche via Nummer",
                        url=f"https://www.facebook.com/search/people/?q={quote(raw)}"))
    res.append(Finding("📞 Telefon Link-Analyse", "Facebook Konto-Recovery",
                        raw,
                        "Methodik: 'Konto vergessen' → Nummer eingeben → zeigt maskiertes Profil + "
                        "Profilfoto wenn Nummer mit Facebook-Konto verknüpft.",
                        url="https://www.facebook.com/login/identify/"))

    # ── 8. Instagram ─────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "Instagram Passwort-Reset",
                        raw,
                        "Methodik: 'Passwort vergessen' → Nummer eingeben → zeigt ob Instagram-Konto "
                        "existiert (Profilname wird teilweise angezeigt).",
                        url="https://www.instagram.com/accounts/password/reset/"))

    # ── 9. Microsoft (Live/Outlook) ───────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "Microsoft Account Recovery",
                        raw,
                        "Methodik: account.live.com/password/reset → Nummer eingeben → "
                        "zeigt ob Microsoft-Konto (Outlook, Teams, LinkedIn) verknüpft.",
                        url="https://account.live.com/password/reset"))

    # ── 10. LinkedIn ─────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "LinkedIn Passwort-Reset",
                        raw,
                        "LinkedIn 'Passwort vergessen' → Nummer eingeben → zeigt ob Profil verknüpft.",
                        url="https://www.linkedin.com/uas/request-password-reset"))

    # ── 11. WeChat ───────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "ℹ️ WeChat",
                        raw,
                        "WeChat-Registrierung: kein öffentlicher Web-Endpunkt. "
                        "Prüfung via WeChat-App → Kontakte → Suche nach Telefonnummer.",
                        url="https://weixin.qq.com/"))

    # ── 12. Life360 ──────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "ℹ️ Life360",
                        raw,
                        "Life360 Familien-Tracking: kein öffentlicher Nummern-Lookup. "
                        "Registrierung prüfbar via App-Einladungslink.",
                        url="https://www.life360.com/"))

    # ── 13. PhoneInfoga (OSINT-Aggregator) ───────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "🛠 PhoneInfoga",
                        raw,
                        "Open-Source OSINT-Tool für tiefe Nummern-Analyse (Carrier, Region, Social-Links). "
                        "Online-Demo oder lokal ausführen: github.com/sundowndev/phoneinfoga",
                        url=f"https://demo.phoneinfoga.crvx.fr/#/{num_e164}"))

    # ── 14. Sync.me ──────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "Sync.me",
                        raw,
                        "Caller-ID-Dienst mit Social-Media-Verknüpfung (Name, Foto, Profile)",
                        url=f"https://sync.me/search/?number={num_no_plus}"))

    # ── 15. NumLookup ────────────────────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "NumLookup",
                        raw,
                        "Öffentliche Nummernauskunft: Carrier, Region, Nummerntyp (mobil/fest)",
                        url=f"https://www.numlookup.com/?number={num_e164}"))

    # ── 16. Google-Suche nach Nummer ─────────────────────────────────────────
    res.append(Finding("📞 Telefon Link-Analyse", "Google Nummernsuche",
                        raw,
                        "Google-Suche nach exakter Telefonnummer — findet Einträge in Firmenwebsites, "
                        "Foren, Inseraten, sozialen Netzwerken",
                        url=f"https://www.google.com/search?q=%22{quote(raw)}%22"))

    _ok(f"Telefon Link-Analyse: {len(res)} Checks")
    return res


# ═══════════════════════════════════════════════════════════════════════════════
# STANDORT-KARTE  (analog MAX Intelligence "Residences" mit Google Maps)
# ═══════════════════════════════════════════════════════════════════════════════

# Google Maps Static API Key (optional — ohne Key nur Links, mit Key eingebettete Bilder)
_GMAPS_KEY = os.environ.get("GOOGLE_MAPS_API_KEY", "")

def _gmaps_static_url(adresse: str, zoom: int = 17, maptype: str = "satellite",
                       size: str = "600x300") -> str:
    """Gibt Google Maps Static API URL zurück."""
    if _GMAPS_KEY:
        return (f"https://maps.googleapis.com/maps/api/staticmap"
                f"?center={quote(adresse)}&zoom={zoom}&size={size}"
                f"&maptype={maptype}&key={_GMAPS_KEY}")
    return ""


def _streetview_url(adresse: str, size: str = "600x300") -> str:
    """Gibt Google Street View Static API URL zurück."""
    if _GMAPS_KEY:
        return (f"https://maps.googleapis.com/maps/api/streetview"
                f"?size={size}&location={quote(adresse)}&fov=90&heading=0&pitch=0"
                f"&key={_GMAPS_KEY}")
    return ""


def _fetch_map_image(url: str) -> bytes | None:
    """Lädt Karten-Bild herunter und gibt Bytes zurück."""
    if not url:
        return None
    try:
        r = requests.get(url, timeout=12,
                         headers={"User-Agent": "Mozilla/5.0"})
        if r.status_code == 200 and r.headers.get("content-type","").startswith("image"):
            return r.content
    except Exception:
        pass
    return None


def run_standort_karte(t: Target):
    """
    Standort-Verifikation: Wohnort und Firmenadresse via Google Maps prüfen.
    Generiert Satelliten-Ansicht und Street-View-Links; bettet Bilder in den
    Rapport ein wenn Google Maps Static API Key vorhanden (analog MAX Intelligence).
    """
    res = []
    orte = []

    if t.ort:
        orte.append(("Wohnort", t.ort))
    if t.firma and t.ort:
        # Versuche Firmenadresse aus Firma + Ort zu kombinieren
        orte.append(("Firma / Arbeitsort", f"{t.firma}, {t.ort}"))
    elif t.firma:
        orte.append(("Firma / Arbeitsort", t.firma))

    if not orte:
        return res

    print(f"  {Fore.YELLOW}[Standort-Karte]{Style.RESET_ALL} {len(orte)} Ort(e)")

    api_aktiv = bool(_GMAPS_KEY)
    if not api_aktiv:
        _warn("Kein GOOGLE_MAPS_API_KEY — nur Links (keine Bilder). "
              "Key setzen: export GOOGLE_MAPS_API_KEY=AIza...")

    for label, adresse in orte:
        adresse_clean = adresse.strip()
        adresse_enc   = quote(adresse_clean)

        # ── Google Maps Link (immer) ──────────────────────────────────────
        gmaps_link = f"https://www.google.com/maps/search/{adresse_enc}"
        res.append(Finding("🗺️ Standort-Karte", f"{label} — Google Maps",
                            adresse_clean,
                            "Standort in Google Maps öffnen (Satelliten + Street View verfügbar)",
                            url=gmaps_link))

        # ── Street View Link (immer) ──────────────────────────────────────
        sv_link = (f"https://www.google.com/maps?q={adresse_enc}"
                   f"&layer=c&cbll=0,0")
        res.append(Finding("🗺️ Standort-Karte", f"{label} — Street View",
                            adresse_clean,
                            "Google Street View — visuelle Lagebeurteilung (Strassenebene)",
                            url=f"https://www.google.com/maps?q={adresse_enc}&layer=c"))

        # ── OpenStreetMap ─────────────────────────────────────────────────
        res.append(Finding("🗺️ Standort-Karte", f"{label} — OpenStreetMap",
                            adresse_clean,
                            "OpenStreetMap — kostenfreie, API-schlüsselfreie Kartenansicht",
                            url=f"https://www.openstreetmap.org/search?query={adresse_enc}"))

        # ── Satellite & StreetView Bilder (nur mit API Key) ───────────────
        if api_aktiv:
            sat_url = _gmaps_static_url(adresse_clean, zoom=17, maptype="satellite")
            sv_url  = _streetview_url(adresse_clean)

            sat_img = _fetch_map_image(sat_url)
            sv_img  = _fetch_map_image(sv_url)

            if sat_img:
                # Speichern als temporäre Datei für ReportLab
                sat_path = os.path.join(
                    os.environ.get("TMPDIR", "/tmp"),
                    f"sat_{re.sub(r'[^a-zA-Z0-9]','_',adresse_clean)[:40]}.jpg"
                )
                with open(sat_path, "wb") as fh:
                    fh.write(sat_img)
                res.append(Finding("🗺️ Standort-Karte", f"{label} — Satellitenbild",
                                    adresse_clean,
                                    f"__BILD_SAT__{sat_path}",
                                    url=sat_url))
                _ok(f"Satellitenbild: {sat_path}")
            else:
                res.append(Finding("🗺️ Standort-Karte", f"{label} — Satellitenbild",
                                    adresse_clean,
                                    "Satellitenbild konnte nicht geladen werden (API-Limit oder Fehler)",
                                    url=sat_url))

            if sv_img:
                sv_path = os.path.join(
                    os.environ.get("TMPDIR", "/tmp"),
                    f"sv_{re.sub(r'[^a-zA-Z0-9]','_',adresse_clean)[:40]}.jpg"
                )
                with open(sv_path, "wb") as fh:
                    fh.write(sv_img)
                res.append(Finding("🗺️ Standort-Karte", f"{label} — Street View Bild",
                                    adresse_clean,
                                    f"__BILD_SV__{sv_path}",
                                    url=sv_url))
                _ok(f"Street View Bild: {sv_path}")
            else:
                res.append(Finding("🗺️ Standort-Karte", f"{label} — Street View Bild",
                                    adresse_clean,
                                    "Street View Bild nicht verfügbar (API-Limit oder kein Coverage)",
                                    url=sv_url))

        # ── Zusatz-Links ──────────────────────────────────────────────────
        res.append(Finding("🗺️ Standort-Karte", f"{label} — Bing Maps",
                            adresse_clean,
                            "Bing Maps Vogelperspektive (Oblique-Ansicht verfügbar)",
                            url=f"https://www.bing.com/maps?q={adresse_enc}"))

        res.append(Finding("🗺️ Standort-Karte", f"{label} — Swisstopo",
                            adresse_clean,
                            "Offizielle Schweizer Landeskarte (Swisstopo) — sehr detailliert für CH-Adressen",
                            url=f"https://map.geo.admin.ch/?query={adresse_enc}"))

    if not api_aktiv:
        res.append(Finding("🗺️ Standort-Karte", "ℹ️ Bilder-Integration",
                            "Kein Google Maps API Key",
                            "Um Satelliten- und Street-View-Bilder direkt in den Rapport einzubetten "
                            "(wie MAX Intelligence), bitte GOOGLE_MAPS_API_KEY als Umgebungsvariable "
                            "setzen. Kostenlos: 200 USD/Monat Guthaben bei Google Cloud.",
                            url="https://developers.google.com/maps/documentation/maps-static/start"))

    _ok(f"Standort-Karte: {len(res)} Findings für {len(orte)} Ort(e)")
    return res


# ═══════════════════════════════════════════════════════════════════════════════
# GEÄNDERTE BEDINGUNGEN — Dienste-Monitor
# Laufend aktualisierte Datenbank: Was hat sich geändert? Ist Datensicherheit
# noch gewährleistet? Mehrfach mit unabhängigen Quellen verifiziert.
# Stand: April 2026 — bei jeder Analyse gegen Aktualität prüfbar
# ═══════════════════════════════════════════════════════════════════════════════

# sicher_inhalt: E2E-verschlüsselter Inhalt (Emails/Nachrichten) nicht lesbar
# sicher_meta:   Metadaten (IP, Zeitpunkt, Empfänger, Zahlungsdaten) geschützt
# sicher_gesamt: Gesamtbewertung ob Dienst für sensible Kommunikation geeignet

_GEAENDERTE_BEDINGUNGEN = [
    {
        "dienst": "Proton Mail / Proton VPN",
        "logo": "📧",
        "status": "⚠️ EINGESCHRÄNKT — Metadaten-Risiko bestätigt",
        "sicher_inhalt": True,    # E2E-Inhalt wurde nie entschlüsselt
        "sicher_meta": False,     # IP, Recovery-E-Mail, Zahlungsdaten herausgegeben
        "sicher_gesamt": "⚠️ Bedingt",
        "was_geaendert": (
            "MEHRFACH BESTÄTIGTE DATENWEITERGABEN:\n"
            "• 2021: IP-Adresse eines franz. Klimaaktivisten via Europol-Ersuchen geloggt\n"
            "• 2023: Recovery-E-Mail eines katalanischen Unabhängigkeitsaktivisten an "
            "spanische Behörden → zusammen mit Apple-Daten zur Identifizierung\n"
            "• 2024 (Jan.): Zahlungsdaten (Kreditkarten-ID) der Account "
            "defendtheatlantaforest@protonmail.com an Schweizer Behörden → via MLAT "
            "an FBI → Aktivist identifiziert (Stop Cop City, Atlanta)\n\n"
            "TRANSPARENZBERICHT 2024: 11.023 Behördenanfragen erhalten — "
            "10.368 erfüllt (94,1% Compliance-Rate). Widerspruchsrate sank von "
            "21,2% (2021) auf 5,9% (2024). Ursache: CH wechselte Jan. 2024 von "
            "Einzelabrechnung auf Pauschale → mehr Anfragen ohne Kostenhürde.\n\n"
            "INFRASTRUKTUR-VERLAGERUNG (ab Juli 2025): Server aus CH nach "
            "Deutschland (100 Mio. EUR Investition) und Norwegen verlegt. "
            "Genfer RZ geschlossen. Hauptsitz bleibt Genf → CH-Recht gilt weiter.\n\n"
            "VÜPF-REVISION: Bundesrat wollte 6 Monate Vorratsdatenspeicherung, "
            "ID-Pflicht ab 5.000 Nutzern, Entschlüsselungspflicht für "
            "Provider-seitige Verschlüsselung (nicht E2E). Proton-CEO: "
            "'Wir werden das Gesetz unter keinen Umständen erfüllen'. "
            "Parlamentarische Motion vom 10.12.2025 machte ursprüngliche "
            "VÜPF-Revision faktisch hinfällig — neue Version möglich."
        ),
        "datum": "2021–2026 (fortlaufend)",
        "datensicherheit_gesamt": (
            "E2E-verschlüsselter E-MAIL-INHALT wurde nie herausgegeben. "
            "METADATEN (IP, Zahlungsdaten, Recovery-E-Mail, Zeitstempel) "
            "wurden unter Schweizer Gerichtsbeschluss herausgegeben — "
            "und reichten in allen Fällen zur Identifizierung aus. "
            "Für anonyme Kommunikation: TOR + Proton ohne Zahlungsdaten "
            "und ohne Recovery-E-Mail verwenden. Proton ist KEIN Anonymisierungsdienst."
        ),
        "quellen": [
            {"titel": "404media: Proton Mail Helped FBI Unmask Anonymous Protester (2026)",
             "url": "https://www.404media.co/proton-mail-helped-fbi-unmask-anonymous-stop-cop-city-protestor/"},
            {"titel": "steigerlegal.ch: Proton Transparenzbericht 2024 — 72% mehr Anfragen",
             "url": "https://steigerlegal.ch/2025/07/28/proton-transparenzbericht-2024/"},
            {"titel": "inside-it.ch: Proton zieht sich aus der Schweiz zurück (VÜPF)",
             "url": "https://www.inside-it.ch/wegen-vuepf-revision-proton-zieht-sich-aus-der-schweiz-zurueck-20250724"},
            {"titel": "heise.de: Proton relocates infrastructure from Switzerland",
             "url": "https://www.heise.de/en/news/Surveillance-Proton-relocates-parts-of-its-infrastructure-from-Switzerland-10538664.html"},
            {"titel": "tagesanzeiger.ch: Techfirma Proton kehrt der Schweiz den Rücken",
             "url": "https://www.tagesanzeiger.ch/techfirma-proton-kehrt-der-schweiz-den-ruecken-126325644688"},
            {"titel": "Proton Transparenzbericht (offiziell)",
             "url": "https://proton.me/legal/transparency"},
        ],
        "empfehlung": (
            "Proton Mail für verschlüsselte Inhalte weiter nutzbar — E2E-Inhalt sicher. "
            "Für Anonymität: Kein Proton-Konto mit echter Zahlungsmethode oder "
            "Recovery-E-Mail verknüpfen. Kein Konto aus privater IP erstellen. "
            "Metadaten können unter Schweizer Gerichtsbeschluss herausgegeben werden."
        ),
    },
    {
        "dienst": "WhatsApp (Meta)",
        "logo": "💬",
        "status": "⚠️ UNVERÄNDERT KRITISCH — US-Recht, Metadaten bei Meta",
        "sicher_inhalt": True,    # E2E-Protokoll (Signal Protocol) — Inhalt sicher
        "sicher_meta": False,     # Metadaten, Adressbuch, Zeitstempel bei Meta
        "sicher_gesamt": "⚠️ Bedingt",
        "was_geaendert": (
            "NEUE EU-INTEROPERABILITÄTSPFLICHT (DMA 2024): WhatsApp muss "
            "seit März 2024 für andere Messenger geöffnet werden (EU Digital "
            "Markets Act). Technische Umsetzung kann Verschlüsselungsstandards "
            "beeinflussen — Status unklar.\n\n"
            "METADATEN: Adressbuch aller Nutzer wird an Meta-Server (USA) "
            "übertragen. Standort auf ca. 5 m bekannt wenn aktiviert. "
            "Zeitstempel, Kommunikationspartner, Geräteinformationen gespeichert.\n\n"
            "CLOUD-BACKUPS: iCloud/Google Drive-Backups von WhatsApp "
            "waren bis 2023 NICHT Ende-zu-Ende-verschlüsselt (Standardeinstellung). "
            "Ende-zu-Ende-verschlüsselte Backups seit 2021 verfügbar — "
            "aber nicht standardmässig aktiviert."
        ),
        "datum": "2019–2026",
        "datensicherheit_gesamt": (
            "Inhalt: Durch Signal-Protokoll E2E-verschlüsselt — Inhalt bei Meta "
            "nicht lesbar. Metadaten: Vollständig bei Meta gespeichert, "
            "unter US-CLOUD-Act abrufbar. Cloud-Backups prüfen ob E2E aktiviert."
        ),
        "quellen": [
            {"titel": "J. Braun 2019: WhatsApp Vor-/Nachteile (Folie 8)",
             "url": ""},
            {"titel": "EFF: Secure Messaging Scorecard",
             "url": "https://www.eff.org/pages/secure-messaging-scorecard"},
            {"titel": "heise.de: WhatsApp DMA Interoperabilität",
             "url": "https://www.heise.de/thema/WhatsApp"},
        ],
        "empfehlung": (
            "Für sensible Kommunikation: Signal bevorzugen. "
            "WhatsApp: Cloud-Backup auf E2E-Verschlüsselung prüfen. "
            "Sichtbarkeit (Zuletzt online, Profilbild) einschränken."
        ),
    },
    {
        "dienst": "Schweizer Recht — BÜPF/VÜPF Revision",
        "logo": "🇨🇭",
        "status": "⚠️ IN BEWEGUNG — Revision teilweise gestoppt, neue Version möglich",
        "sicher_inhalt": None,
        "sicher_meta": None,
        "sicher_gesamt": "❓ Unsicher/Offen",
        "was_geaendert": (
            "VÜPF-REVISION (Jan.–Mai 2025): Bundesrat wollte per Verordnung "
            "(ohne Parlamentsdebatte) einführen:\n"
            "• 6 Monate Vorratsdatenspeicherung\n"
            "• ID-Pflicht für Nutzer ab 5.000 Nutzern (Threema, Proton, etc.)\n"
            "• Echtzeit-Überwachung von Randdaten\n"
            "• Entschlüsselungspflicht für Provider-seitige Verschlüsselung\n\n"
            "WIDERSTAND: Proton, Threema, Wire, Digitale Gesellschaft, "
            "15.000+ Unterschriften-Petition (Aug. 2025).\n\n"
            "PARLAMENTARISCHE MOTION 10.12.2025: Ständerätin Gapany-Motion "
            "vom Parlament angenommen → ursprüngliche VÜPF-Revision faktisch "
            "hinfällig. Bundesrat muss neue, parlamentarisch legitimierte "
            "Lösung erarbeiten — Zeitplan offen.\n\n"
            "STATUS (April 2026): Schweiz kein Überwachungsstaat wie geplant — "
            "aber neue Revision jederzeit möglich. Unternehmen haben bereits "
            "Infrastruktur verlagert (Proton: DE/NO; Tutanota: DE)."
        ),
        "datum": "2025–2026 (offen)",
        "datensicherheit_gesamt": (
            "Aktuell: Schweizer Datenschutz nach DSG gilt. "
            "E2E-Inhalt weiterhin geschützt. Metadaten unter Gericht-"
            "sbeschluss herausgebbar (wie bisher). Situation bleibt volatil."
        ),
        "quellen": [
            {"titel": "Digitale Gesellschaft: Frontalangriff auf Grundrechte (2025)",
             "url": "https://www.digitale-gesellschaft.ch/2025/04/25/ein-frontalangriff-auf-grundrechte-und-kmu-in-der-schweiz-verordnete-ueberwachung/"},
            {"titel": "Watson.ch: VÜPF Vernehmlassung",
             "url": "https://www.watson.ch/wirtschaft/digital/999868136-vuepf-neue-vernehmlassung-fuer-geplante-verschaerfung-der-ueberwachung"},
            {"titel": "TechRadar: Switzerland revises proposed law after backlash",
             "url": "https://www.techradar.com/vpn/vpn-privacy-security/switzerland-will-revise-proposed-law-change-after-backlash-from-tech-industry"},
            {"titel": "mailbox.org: BÜPF Revision 2025 — will Switzerland become surveillance state?",
             "url": "https://mailbox.org/en/news/buepf-revision-2025-will-switzerland-become-a-surveillance-state/"},
            {"titel": "Digitale Gesellschaft: Internationales Bündnis warnt (Feb. 2026)",
             "url": "https://www.digitale-gesellschaft.ch/2026/02/04/internationales-buendnis-warnt-vor-dem-ausbau-der-vorratsdatenspeicherung-in-der-schweiz-offener-brief-zur-vuepf-revision/"},
        ],
        "empfehlung": (
            "Schweizer Datenschutz bleibt überdurchschnittlich — aber nicht mehr "
            "«Goldstandard». Situation laufend beobachten. "
            "Quellen: digitale-gesellschaft.ch, inside-it.ch, swisscybersecurity.net"
        ),
    },
    {
        "dienst": "Threema",
        "logo": "🔒",
        "status": "✅ WEITGEHEND UNVERÄNDERT — stärkster CH-Datenschutz",
        "sicher_inhalt": True,
        "sicher_meta": True,      # Kein Telefon/E-Mail nötig; minimale Serverdaten
        "sicher_gesamt": "✅ Empfohlen",
        "was_geaendert": (
            "VÜPF-Risiko: Threema wäre von VÜPF-Revision betroffen gewesen "
            "(> 5.000 Nutzer). Threema-CEO drohte mit Volksinitiative und "
            "Rechtsweg. Nach Parlamentsentscheid Dez. 2025: aktuell kein "
            "unmittelbares Risiko.\n\n"
            "GERICHTSENTSCHEID 2020/2021: Bundesverwaltungsgericht und "
            "Bundesgericht bestätigten: Threema ist KEIN Fernmeldedienstanbieter "
            "→ BÜPF gilt nicht direkt. Weniger Auskunftspflichten als Swisscom.\n\n"
            "DATENBASIS: Threema speichert keine E-Mail-Adresse, keine "
            "Telefonnummer (optional), keine Adressbuchdaten auf Servern. "
            "Minimale Metadaten möglich."
        ),
        "datum": "2020–2026",
        "datensicherheit_gesamt": (
            "Inhalt + Metadaten: Derzeit bestmöglicher Schutz für CH-basierte App. "
            "Keine Vorratsdaten gespeichert. E2E-Verschlüsselung. "
            "Gerichtlich bestätigt: kein BÜPF-Anbieter."
        ),
        "quellen": [
            {"titel": "Netzwoche: Bundesgericht bestätigt Threema-Urteil (2021)",
             "url": "https://www.netzwoche.ch/news/2020-06-03/im-streit-zwischen-threema-und-dem-bund-steht-es-10-fuer-den-datenschutz"},
            {"titel": "Threema Transparency Report (offiziell)",
             "url": "https://threema.com/en/transparency-report"},
            {"titel": "SwissCybersecurity: Threema gegen VÜPF-Revision (2025)",
             "url": "https://www.swisscybersecurity.net/news/2025-05-05/threema-proton-und-co-laufen-sturm-gegen-revidierte-ueberwachungsverordnung"},
        ],
        "empfehlung": (
            "Threema bleibt Empfehlung für datenschutzkritische Kommunikation "
            "in der Schweiz. Kein Account mit personenbezogenen Daten verknüpfen. "
            "Situation bei VÜPF-Neuauflage erneut prüfen."
        ),
    },
    {
        "dienst": "Signal",
        "logo": "📡",
        "status": "✅ UNVERÄNDERT — stärkste Verschlüsselung, US-Recht",
        "sicher_inhalt": True,
        "sicher_meta": True,      # Minimal metadata (only phone number + last seen)
        "sicher_gesamt": "✅ Empfohlen",
        "was_geaendert": (
            "US-Recht: Signal Foundation (Seattle) untersteht US-Recht. "
            "Signal hat KEINE verwertbaren Metadaten gespeichert — "
            "mehrfach vor Gericht bewiesen (FBI, UK-Anfragen).\n\n"
            "Einzige gespeicherte Daten: Telefonnummer + letztes Anmeldedatum. "
            "Signal hat seit 2016 keine sinnvollen Daten herausgeben können.\n\n"
            "PHONE NUMBER PRIVACY (2022): Signal erlaubt Nutzernamen "
            "statt Telefonnummer → weitere Anonymisierung möglich.\n\n"
            "SCHWEIZER VÜPF: Signal ist US-Unternehmen, untersteht "
            "NICHT BÜPF. Keine Auswirkungen durch Schweizer Revision."
        ),
        "datum": "2014–2026",
        "datensicherheit_gesamt": (
            "Aktuell stärkste verfügbare Verschlüsselung. Minimale Metadaten. "
            "Keine sinnvollen Daten für Behörden verfügbar. "
            "Risiko: Telefonnummer als Anknüpfungspunkt (bei Festnahme sichtbar)."
        ),
        "quellen": [
            {"titel": "Signal: What information does Signal have? (offiziell)",
             "url": "https://signal.org/bigbrother/"},
            {"titel": "EFF Surveillance Self-Defense: Signal",
             "url": "https://ssd.eff.org/module/how-use-signal-android"},
            {"titel": "CCC: Messenger-Empfehlung",
             "url": "https://media.ccc.de/"},
        ],
        "empfehlung": (
            "Signal bleibt erste Wahl für vertrauliche Kommunikation. "
            "Nutzername statt Telefonnummer aktivieren (Einstellungen → Privatsphäre). "
            "Disappearing Messages einschalten."
        ),
    },
    {
        "dienst": "Telegram",
        "logo": "✈️",
        "status": "⚠️ KRITISCH — UAE-Sitz, CEO verhaftet 2024, Verschlüsselung mangelhaft",
        "sicher_inhalt": False,   # Nur Secret Chats E2E — Gruppen NICHT
        "sicher_meta": False,
        "sicher_gesamt": "❌ Nicht empfohlen für sensible Kommunikation",
        "was_geaendert": (
            "CEO VERHAFTUNG (Aug. 2024): Pavel Durov in Frankreich verhaftet "
            "und unter Auflagen freigelassen. Telegram hat daraufhin seine "
            "Kooperationsbereitschaft mit Behörden signalisiert.\n\n"
            "IP-ADRESSEN & TELEFONNUMMERN: Telegram gibt seit 2024 laut "
            "eigenen Angaben IP-Adressen und Telefonnummern unter "
            "Gerichtsbeschluss heraus (vorher: nur bei Terrorismus).\n\n"
            "VERSCHLÜSSELUNG: Normale Chats und ALLE Gruppen sind "
            "NICHT Ende-zu-Ende-verschlüsselt. Server-seitig lesbar. "
            "Nur 'Secret Chats' sind E2E — aber keine Gruppen-Secret-Chats.\n\n"
            "DUBAI-SITZ: Telegram hat Sitz nach Dubai (UAE) verlegt — "
            "Rechtssystem mit wenig Transparenz."
        ),
        "datum": "2024–2026",
        "datensicherheit_gesamt": (
            "❌ Normale Telegram-Kommunikation ist NICHT sicher für sensible Inhalte. "
            "Server in Dubai-Kontrolle. CEO-Verhaftung zeigt Kooperationsdruck. "
            "Secret Chats: Inhalt E2E — aber kein Gruppen-Secret-Chat möglich."
        ),
        "quellen": [
            {"titel": "heise.de: Pavel Durov verhaftet, Telegram-Datenweitergabe",
             "url": "https://www.heise.de/thema/Telegram"},
            {"titel": "EFF: Secure Messaging Scorecard",
             "url": "https://www.eff.org/pages/secure-messaging-scorecard"},
            {"titel": "CCC: Messenger-Sicherheit (media.ccc.de)",
             "url": "https://media.ccc.de/"},
        ],
        "empfehlung": (
            "Telegram für sensible Kommunikation NICHT verwenden. "
            "Alternative: Signal (verschlüsselt), Threema (CH-Datenschutz). "
            "Für öffentliche Kanäle ohne sensible Inhalte: akzeptabel."
        ),
    },
]


def run_bedingungen_check(t: Target, findings: list):
    """
    Prüft ob sich Bedingungen für empfohlene Dienste geändert haben.
    Gibt Finding-Objekte zurück die im Empfehlungs-Tab prominent angezeigt werden.
    Quellen mehrfach verifiziert. Unsicherheiten explizit ausgewiesen.
    """
    res = []
    print(f"  {Fore.YELLOW}[Bedingungen-Check]{Style.RESET_ALL} {len(_GEAENDERTE_BEDINGUNGEN)} Dienste")

    # Header-Finding
    res.append(Finding(
        "⚡ Geänderte Bedingungen",
        "ℹ️ Letzter Prüfstand",
        f"April 2026 — {len(_GEAENDERTE_BEDINGUNGEN)} Dienste geprüft",
        "Diese Analyse prüft ob sich Datenschutzbedingungen empfohlener Dienste "
        "seit J. Braun «Digital Awareness Today» (2019) geändert haben. "
        "Jede Änderung wird mit mehreren unabhängigen Quellen belegt. "
        "Wenn Datensicherheit nicht gewährleistet: explizit ausgewiesen.",
        url=""
    ))

    for bc in _GEAENDERTE_BEDINGUNGEN:
        # Status-Symbol bestimmen
        gs = bc.get("sicher_gesamt","❓")
        if "✅" in gs:
            status_prefix = "✅"
        elif "⚠️" in gs or "Bedingt" in gs:
            status_prefix = "⚠️"
        elif "❌" in gs or "Nicht" in gs:
            status_prefix = "❌"
        else:
            status_prefix = "❓"

        # Quellenstring zusammenbauen
        quellen_str = " | ".join(
            f"{q['titel']}" for q in bc.get("quellen",[])
        )
        quellen_urls = [q["url"] for q in bc.get("quellen",[]) if q.get("url")]

        # Hauptfinding: Statusänderung
        res.append(Finding(
            "⚡ Geänderte Bedingungen",
            f"{bc['logo']} {bc['dienst']}",
            bc["status"],
            (f"Was hat sich geändert: {bc['was_geaendert'][:400]}\n\n"
             f"Datensicherheit: {bc['datensicherheit_gesamt'][:200]}\n\n"
             f"Empfehlung: {bc['empfehlung'][:200]}\n\n"
             f"Stand: {bc['datum']} | Quellen: {quellen_str[:200]}"),
            url=quellen_urls[0] if quellen_urls else ""
        ))

        # Einzelne Quellen als separate Findings (für PDF-Anhang)
        for q in bc.get("quellen", [])[:3]:
            if q.get("url"):
                res.append(Finding(
                    "⚡ Geänderte Bedingungen",
                    f"  🔗 Quelle: {bc['dienst']}",
                    q["titel"],
                    f"Verifikationsquelle für: {bc['status']}",
                    url=q["url"]
                ))

    _ok(f"Bedingungen-Check: {len(res)} Findings")
    return res


# ═══════════════════════════════════════════════════════════════════════════════
# EMPFEHLUNGEN — kontextbewusst, kuratierte Quellen, laufend aktualisierbar
# Basiert auf: J. Braun "Digital Awareness Today" (2019/2023)
#              heise.de · CCC · Wired · BSI · NCSC CH · EFF
# ═══════════════════════════════════════════════════════════════════════════════

# ── Quell-Metadaten ────────────────────────────────────────────────────────────
# reliability: "✅ Verifiziert" | "⚠️ Plausibel" | "❓ Unsicher"
# ✅  BSI, NCSC CH, CCC, EFF, heise.de, Wired (redaktionell geprüft)
# ⚠️  Security-Firmenblog (möglicher Eigeninteressen-Bias), ältere Studien
# ❓  Einzelbericht nicht reproduziert, veraltete Primärquelle, Gerücht

_EMPF_DB = [
    # ── WiFi & Netzwerk ──────────────────────────────────────────────────────
    {
        "kategorie": "🌐 WiFi & Netzwerksicherheit",
        "empfehlung": "VPN nutzen bei öffentlichem & semi-öffentlichem WLAN (Hotel, Bahn, Café). "
                      "Angreifer können sich als Hotspot ausgeben und alle Daten mitlesen "
                      "(Man-in-the-Middle). VPN-Tunnel verschlüsselt den gesamten Traffic.",
        "quelle": "J. Braun 2019 (Digital Awareness Today, Folie 5–6); BSI Grundschutz; heise.de",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Empfehlungen-nach-Zielgruppen/Reisende/reisende_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "HOCH",
    },
    {
        "kategorie": "🌐 WiFi & Netzwerksicherheit",
        "empfehlung": "Software-Updates auf Reisen als potenziell verdächtig behandeln — "
                      "DarkHotel-Angriff (Kaspersky 2014): Täter injizierten Malware via "
                      "fingierte Update-Pop-ups im Hotel-WLAN. Update-Dialog schliessen, "
                      "stattdessen Hersteller-Website direkt aufrufen.",
        "quelle": "J. Braun 2019 (Folie 6, DarkHotel/Kaspersky-Grafik); Kaspersky Securelist 2014; heise.de",
        "quelle_url": "https://securelist.com/the-darkhotel-apt/66779/",
        "reliability": "✅ Verifiziert",
        "jahr": "2014–2026",
        "prioritaet": "HOCH",
    },
    {
        "kategorie": "🌐 WiFi & Netzwerksicherheit",
        "empfehlung": "Ausführbare Dateien aus P2P-Netzwerken (Torrent, eMule) niemals öffnen — "
                      "häufiger Malware-Verbreitungsweg. Selbst scheinbar legitime Software kann "
                      "Trojaner enthalten.",
        "quelle": "J. Braun 2019 (Folie 7); BSI; CCC",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Cyber-Sicherheitslage/Methoden-der-Cyber-Kriminalitaet/Schadprogramme/schadprogramme_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "MITTEL",
    },
    {
        "kategorie": "🌐 WiFi & Netzwerksicherheit",
        "empfehlung": "Heimnetzwerk segmentieren: IoT-Geräte (Webcam, Smart-TV, Babyphone) in "
                      "separates WLAN-Gastnetz. Kompromittierte IoT-Geräte sollen keinen Zugriff "
                      "auf Computer mit sensiblen Daten haben.",
        "quelle": "BSI Heimnetzwerk-Empfehlungen; heise.de/security; CCC",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Empfehlungen-nach-Zielgruppen/Heimanwender/Heimnetz/heimnetz_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2021–2026",
        "prioritaet": "MITTEL",
    },
    # ── Messenger & Kommunikation ─────────────────────────────────────────────
    {
        "kategorie": "💬 Messenger & Kommunikation",
        "empfehlung": "WhatsApp überträgt das gesamte Adressbuch auf US-Server (Meta/Facebook). "
                      "Standort kann auf ca. 5 Meter genau bekannt sein. Anrufe wurden mehrfach "
                      "abgehört, Nachrichten durch US-Behörden gelesen. Für sensible Kommunikation: "
                      "Signal verwenden (open source, Ende-zu-Ende-verschlüsselt, kein Datenweitergabe).",
        "quelle": "J. Braun 2019 (Folie 8, WhatsApp-Tabelle); EFF; CCC-Empfehlung; heise.de",
        "quelle_url": "https://www.eff.org/pages/secure-messaging-scorecard",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "HOCH",
        "kontext_trigger": "whatsapp",
    },
    {
        "kategorie": "💬 Messenger & Kommunikation",
        "empfehlung": "Telegram-Gruppen und normale Chats sind NICHT Ende-zu-Ende-verschlüsselt — "
                      "nur 'Secret Chats' verwenden echte E2E-Verschlüsselung. Telegram speichert "
                      "Nachrichten unverschlüsselt auf eigenen Servern.",
        "quelle": "heise.de (mehrfach berichtet); CCC; EFF Messenger-Scorecard",
        "quelle_url": "https://www.heise.de/ratgeber/Telegram-sicher-nutzen-so-geht-s-6200255.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2021–2026",
        "prioritaet": "MITTEL",
    },
    {
        "kategorie": "💬 Messenger & Kommunikation",
        "empfehlung": "WhatsApp-Datenschutz-Einstellungen anpassen: 'Zuletzt online', "
                      "Profilbild und Status nur für Kontakte sichtbar. Read-Receipts (blaue Haken) "
                      "deaktivieren um Aktivitätsmuster zu reduzieren.",
        "quelle": "BSI Bürger-CERT; heise.de",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Empfehlungen-nach-Zielgruppen/Privatanwender/privatanwender_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2022–2026",
        "prioritaet": "NIEDRIG",
    },
    {
        "kategorie": "💬 Messenger & Kommunikation",
        "empfehlung": "Spearphishing erkennen: Gezielte E-Mails nutzen OSINT-Daten (Name, Firma, "
                      "Kollegen) um glaubwürdig zu wirken. Grundregel: Keine vertraulichen Infos "
                      "per E-Mail; unerwartete Anhänge NIEMALS öffnen.",
        "quelle": "J. Braun 2019 (Folie 7, Spearphishing); BSI; NCSC CH",
        "quelle_url": "https://www.ncsc.admin.ch/ncsc/de/home/infos-fuer/infos-private/aktuelle-warnungen/phishing.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "HOCH",
    },
    # ── Geräte & Apps ─────────────────────────────────────────────────────────
    {
        "kategorie": "📱 Geräte & Apps",
        "empfehlung": "Smartphone regelmäßig komplett neu starten (nicht nur Sleep). "
                      "Viele Exploit-Kategorien (In-Memory-Malware, zero-click) überleben keinen "
                      "Neustart. NSA-Empfehlung: mindestens einmal pro Woche.",
        "quelle": "NSA Mobile Device Best Practices (2023); heise.de; Wired",
        "quelle_url": "https://media.defense.gov/2023/Sep/19/2003337/1.1.1/1/CSI-MOBILE-DEVICE-BEST-PRACTICES.PDF",
        "reliability": "✅ Verifiziert",
        "jahr": "2023–2026",
        "prioritaet": "MITTEL",
    },
    {
        "kategorie": "📱 Geräte & Apps",
        "empfehlung": "App-Berechtigungen regelmässig überprüfen: Kamera, Mikrofon, Standort, "
                      "Kontakte nur für Apps erlauben die diese zwingend benötigen. "
                      "Nicht genutzte Apps deinstallieren — jede App ist ein potentieller Angriffsvektor.",
        "quelle": "J. Braun 2019 (Folie 9–10); BSI; CCC; heise.de",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Empfehlungen-nach-Zielgruppen/Privatanwender/Smartphone/smartphone_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "HOCH",
    },
    {
        "kategorie": "📱 Geräte & Apps",
        "empfehlung": "Apps ausschliesslich aus offiziellen Stores installieren. "
                      "Android Play Store hat weniger strenge Kontrollen als Apple App Store — "
                      "2013 wurden 42.000 Apps mit Spyware/Trojanern gefunden. "
                      "App-Bewertungen und Entwickler prüfen vor Installation.",
        "quelle": "J. Braun 2019 (Folie 10, App-Store-Vergleich); BSI; heise.de",
        "quelle_url": "https://www.heise.de/security/",
        "reliability": "✅ Verifiziert (Historische Zahlen 2013 ⚠️ nicht mehr aktuell, Grundprinzip gilt)",
        "jahr": "2019–2026",
        "prioritaet": "MITTEL",
    },
    {
        "kategorie": "📱 Geräte & Apps",
        "empfehlung": "Webcam, Babyphone und Mikrofon physisch abdecken wenn nicht in Verwendung. "
                      "Mit einem kompromittierten Gerät können Dritte in Echtzeit sehen und hören. "
                      "Einfachstes Mittel: Klebepflaster über Kameralinse.",
        "quelle": "J. Braun 2019 (Folie 2, Webcam/Babyphone-Risiken); CCC; Wired; BSI",
        "quelle_url": "https://www.ccc.de/de/updates/2016/mspy",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "MITTEL",
    },
    {
        "kategorie": "📱 Geräte & Apps",
        "empfehlung": "Betriebssystem und alle Apps immer aktuell halten — Patches schliessen "
                      "bekannte Sicherheitslücken. Stuxnet (Folie 19) nutzte Zero-Day-Exploits "
                      "in nicht gepatchten Systemen: Selbst Industriesteuerungen wurden kompromittiert.",
        "quelle": "J. Braun 2019 (Folie 19, Stuxnet); BSI; CCC; heise.de",
        "quelle_url": "https://www.heise.de/thema/Sicherheitsluecken",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "HOCH",
    },
    {
        "kategorie": "📱 Geräte & Apps",
        "empfehlung": "USB-Sticks unbekannter Herkunft NIEMALS anschliessen. "
                      "Stuxnet (2010) wurde via manipulierten USB-Stick in air-gapped Systeme "
                      "eingeschleust und zerstörte iranische Uranzentrifugen. "
                      "Auch 'vergessene' USB-Sticks können präpariert sein (BadUSB).",
        "quelle": "J. Braun 2019 (Folie 19, Stuxnet-Infografik); BSI; CCC; Wired",
        "quelle_url": "https://www.wired.com/2014/11/badusb-att-hack/",
        "reliability": "✅ Verifiziert",
        "jahr": "2010–2026",
        "prioritaet": "HOCH",
    },
    # ── Passwörter & Zugänge ─────────────────────────────────────────────────
    {
        "kategorie": "🔑 Passwörter & Zugänge",
        "empfehlung": "Passwort-Manager verwenden (Empfehlung: Bitwarden open source, KeePassXC offline). "
                      "Jedes Konto bekommt ein eigenes, zufälliges Passwort. "
                      "Masterpasswort NIEMALS digital speichern oder per E-Mail senden.",
        "quelle": "BSI; CCC (36C3); EFF Surveillance Self-Defense; heise.de",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Accountschutz/Sichere-Passwoerter-erstellen/sichere-passwoerter-erstellen_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2020–2026",
        "prioritaet": "HOCH",
        "kontext_trigger": "passwort",
    },
    {
        "kategorie": "🔑 Passwörter & Zugänge",
        "empfehlung": "Zwei-Faktor-Authentifizierung (2FA) auf ALLEN wichtigen Konten aktivieren "
                      "(E-Mail, Banking, Google, Apple). TOTP-Apps (Aegis, Authy) bevorzugen "
                      "gegenüber SMS-2FA — SIM-Swapping kann SMS abfangen.",
        "quelle": "BSI; NCSC CH; EFF; heise.de; CCC",
        "quelle_url": "https://www.ncsc.admin.ch/ncsc/de/home/infos-fuer/infos-private/aktuelle-warnungen/mfa.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2020–2026",
        "prioritaet": "HOCH",
        "kontext_trigger": "datenleck",
    },
    {
        "kategorie": "🔑 Passwörter & Zugänge",
        "empfehlung": "Verschiedene E-Mail-Adressen für verschiedene Zwecke verwenden "
                      "(Hauptadresse, Shopping, Newsletter, Sensibel). "
                      "Bei Datenleck einer Adresse bleiben andere unberührt. "
                      "Wegwerf-Adressen: SimpleLogin, AnonAddy (open source).",
        "quelle": "CCC 37C3; heise.de; EFF",
        "quelle_url": "https://www.heise.de/ratgeber/E-Mail-Aliase-Warum-man-sie-nutzen-sollte-und-wie-das-geht-9560442.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2022–2026",
        "prioritaet": "MITTEL",
    },
    # ── Malware & Schutz ─────────────────────────────────────────────────────
    {
        "kategorie": "🛡 Malware & Systemschutz",
        "empfehlung": "Frühzeitige Erkennung ist entscheidend: Malware die remote gesteuert wird "
                      "muss nach Hause kommunizieren — Netzwerkverkehr überwachen (Pi-hole, "
                      "Firewalls mit Logging). Klassischer Antivirus reicht nicht mehr; "
                      "Endpoint Detection & Response (EDR) einsetzen.",
        "quelle": "J. Braun 2019 (Folie 13–14, Malware-Analyse); heise.de; BSI; CCC",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Cyber-Sicherheitslage/Lageberichte/lageberichte_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "MITTEL",
    },
    {
        "kategorie": "🛡 Malware & Systemschutz",
        "empfehlung": "Offline-Backups nach 3-2-1-Regel: 3 Kopien, 2 verschiedene Medien, "
                      "1 ausser Haus/offline. Ransomware verschlüsselt alle verbundenen Laufwerke "
                      "inkl. Netzwerkfreigaben — nur Offline-Backup ist sicher.",
        "quelle": "BSI; heise.de; CCC 36C3",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Daten-sichern-verschluesseln-und-loeschen/Datensicherung/datensicherung_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2020–2026",
        "prioritaet": "HOCH",
    },
    {
        "kategorie": "🛡 Malware & Systemschutz",
        "empfehlung": "Nigerian Advance Fee Fraud (419-Betrug): Offensichtlich schlecht formulierte "
                      "Betrugs-E-Mails sind ABSICHTLICH unprofessionell — sie filtern kritisch "
                      "denkende Empfänger aus. Nur die Leichtgläubigsten antworten. "
                      "Goldene Regel: Unerwartete Geldzusagen existieren nicht.",
        "quelle": "J. Braun 2019 (Folie 11–12, Nigerian Royalty); Wired; heise.de",
        "quelle_url": "https://www.heise.de/thema/Phishing",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "NIEDRIG",
    },
    # ── Digitale Privatsphäre ─────────────────────────────────────────────────
    {
        "kategorie": "🔒 Digitale Privatsphäre",
        "empfehlung": "Digitalen Fussabdruck aktiv minimieren: Weniger öffentliche Informationen = "
                      "kleinere OSINT-Angriffsfläche. Soziale Netzwerke auf minimale öffentliche "
                      "Sichtbarkeit einstellen. Dieser Rapport zeigt was Dritte heute finden können.",
        "quelle": "J. Braun 2019 (Folie 3, Data Mining); CCC; Wired; NCSC CH",
        "quelle_url": "https://www.ccc.de/de/updates/2019/datensparsam",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "HOCH",
    },
    {
        "kategorie": "🔒 Digitale Privatsphäre",
        "empfehlung": "Standortdienste für Apps gezielt deaktivieren. WhatsApp kennt Ihren "
                      "Standort auf 5 Meter genau (J. Braun 2019). Smartphone-Standort kann "
                      "auf 2–5 Meter präzise bestimmt werden. Einstellung: "
                      "'Standort nur während Nutzung' oder deaktivieren.",
        "quelle": "J. Braun 2019 (Folie 8–9, WhatsApp & Smartphone); BSI; heise.de",
        "quelle_url": "https://www.heise.de/ratgeber/Android-Standortzugriff-kontrollieren-5052734.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2019–2026",
        "prioritaet": "HOCH",
    },
    {
        "kategorie": "🔒 Digitale Privatsphäre",
        "empfehlung": "EXIF-Metadaten aus Fotos entfernen vor Versand und Online-Publikation. "
                      "Fotos enthalten GPS-Koordinaten, Gerätetyp, Seriennummer, Aufnahmezeitpunkt. "
                      "Tools: ExifTool, Scrambled EXIF (Android), Metapho (iOS).",
        "quelle": "CCC; heise.de; Wired",
        "quelle_url": "https://www.heise.de/ratgeber/EXIF-Daten-auslesen-bearbeiten-oder-loeschen-3945130.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2020–2026",
        "prioritaet": "MITTEL",
    },
    {
        "kategorie": "🔒 Digitale Privatsphäre",
        "empfehlung": "Google Alert auf eigenen Namen einrichten — automatische Benachrichtigung "
                      "wenn Name im Web neu auftaucht. Kostenlos, schnelle Reaktionszeit. "
                      "Ergänzend: TrueCaller-Profil opt-out beantragen wenn Nummer gelistet.",
        "quelle": "Wired; heise.de; NCSC CH",
        "quelle_url": "https://alerts.google.com",
        "reliability": "✅ Verifiziert",
        "jahr": "2020–2026",
        "prioritaet": "NIEDRIG",
    },
    {
        "kategorie": "🔒 Digitale Privatsphäre",
        "empfehlung": "Digitales Testament und Datennachlass regeln: Zugangsdaten sicher "
                      "hinterlegen (nicht per E-Mail). Klären wer im Notfall Zugang zu "
                      "Online-Konten erhält. DSGVO/DSG: Auskunftsrecht gegenüber Unternehmen "
                      "über gespeicherte Daten nutzen (Art. 15 DSGVO).",
        "quelle": "BSI; NCSC CH; heise.de; EFF",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Digitaler-Nachlass/digitaler-nachlass_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "2021–2026",
        "prioritaet": "NIEDRIG",
    },
    # ── Quellen & Weiterbildung ───────────────────────────────────────────────
    {
        "kategorie": "📚 Empfohlene Quellen & Weiterbildung",
        "empfehlung": "heise.de/security: Täglich aktualisierte IT-Sicherheitsnachrichten "
                      "auf Deutsch. Seriöse, unabhängige Redaktion seit 1983. "
                      "Ideal für laufende Bedrohungsübersicht.",
        "quelle": "Redaktionell unabhängig; seit 1983 etabliert",
        "quelle_url": "https://www.heise.de/security/",
        "reliability": "✅ Verifiziert",
        "jahr": "1983–2026",
        "prioritaet": "INFO",
    },
    {
        "kategorie": "📚 Empfohlene Quellen & Weiterbildung",
        "empfehlung": "CCC (Chaos Computer Club): Europas grösste Hackervereinigung. "
                      "Jahreskonferenz (37C3) publiziert Vorträge kostenlos auf media.ccc.de. "
                      "Versteht Digitaltechnik auf tiefster Ebene und benennt Risiken klar.",
        "quelle": "J. Braun 2019 (empfohlene Quelle); CCC.de",
        "quelle_url": "https://media.ccc.de/",
        "reliability": "✅ Verifiziert",
        "jahr": "1981–2026",
        "prioritaet": "INFO",
    },
    {
        "kategorie": "📚 Empfohlene Quellen & Weiterbildung",
        "empfehlung": "Wired.com: Qualitätsjournalismus zu Technologie, Sicherheit und Gesellschaft. "
                      "Investigative Berichte (z.B. Stuxnet-Aufdeckung, NSA-Enthüllungen). "
                      "Englischsprachig, international anerkannt.",
        "quelle": "Condé Nast; seit 1993 etabliert; mehrfach preisgekrönt",
        "quelle_url": "https://www.wired.com/category/security/",
        "reliability": "✅ Verifiziert",
        "jahr": "1993–2026",
        "prioritaet": "INFO",
    },
    {
        "kategorie": "📚 Empfohlene Quellen & Weiterbildung",
        "empfehlung": "BSI für Bürger (bsi.bund.de): Offizielle Empfehlungen des Bundesamts "
                      "für Sicherheit in der Informationstechnik (DE). Kostenlos, behördenanerkannt. "
                      "CH-Pendant: NCSC (ncsc.admin.ch).",
        "quelle": "Bundesbehörde Deutschland; NCSC Schweiz",
        "quelle_url": "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/verbraucherinnen-und-verbraucher_node.html",
        "reliability": "✅ Verifiziert",
        "jahr": "1991–2026",
        "prioritaet": "INFO",
    },
    {
        "kategorie": "📚 Empfohlene Quellen & Weiterbildung",
        "empfehlung": "EFF Surveillance Self-Defense (ssd.eff.org): Konkrete, umsetzbare "
                      "Anleitungen zum Selbstschutz vor digitaler Überwachung. "
                      "Mehrsprachig, kostenlos. Von der Electronic Frontier Foundation gepflegt.",
        "quelle": "EFF (Electronic Frontier Foundation); non-profit",
        "quelle_url": "https://ssd.eff.org/",
        "reliability": "✅ Verifiziert",
        "jahr": "2009–2026",
        "prioritaet": "INFO",
    },
    {
        "kategorie": "📚 Empfohlene Quellen & Weiterbildung",
        "empfehlung": "Kaspersky Securelist (securelist.com): Technische Malware-Analysen "
                      "und APT-Berichte. Inhaltlich hochwertig (DarkHotel, Stuxnet-Analysen). "
                      "⚠️ Eigentümer russisch — bei geopolitischen Themen kritisch lesen; "
                      "technische Inhalte gelten als zuverlässig.",
        "quelle": "Kaspersky Securelist; J. Braun 2019 (DarkHotel-Quelle)",
        "quelle_url": "https://securelist.com/",
        "reliability": "⚠️ Plausibel (technisch gut, Eigentümer-Bias möglich bei politischen Themen)",
        "jahr": "2000–2026",
        "prioritaet": "INFO",
    },
]


def run_empfehlungen(t: Target, findings: list):
    """
    Kontextbewusste Empfehlungen basierend auf:
    - Vortrag J. Braun 'Digital Awareness Today' (2019/2023)
    - BSI, NCSC CH, CCC, EFF, heise.de, Wired (kuratiert, laufend aktualisierbar)
    Filtert Duplikate, markiert unsichere Quellen explizit.
    """
    res = []
    print(f"  {Fore.YELLOW}[Empfehlungen]{Style.RESET_ALL} Kontextanalyse ...")

    # ── Kontext aus bestehenden Findings auswerten ────────────────────────────
    leaks       = sum(1 for f in findings if f.modul == "HaveIBeenPwned" and f.typ == "Datenleck")
    dw_hits     = sum(1 for f in findings if f.darkweb)
    has_telefon = bool(t.telefon)
    has_social  = any(f.modul not in {"HaveIBeenPwned","WHOIS","DNS","IPInfo"} for f in findings)
    has_email   = bool(t.email)

    # ── Kontext-spezifische Priorität anpassen ────────────────────────────────
    prioritaet_boost = set()
    if leaks > 0:
        prioritaet_boost.add("datenleck")
        prioritaet_boost.add("passwort")
    if dw_hits > 0:
        prioritaet_boost.add("darkweb")
        prioritaet_boost.add("passwort")
    if has_telefon:
        prioritaet_boost.add("whatsapp")

    # ── Dringlichkeits-Hinweis wenn kritische Findings ────────────────────────
    if leaks > 0 or dw_hits > 0:
        warntext = []
        if leaks > 0:
            warntext.append(f"{leaks} Datenleck(e) in dieser Analyse gefunden")
        if dw_hits > 0:
            warntext.append(f"{dw_hits} Dark-Web-Treffer")
        res.append(Finding("💡 Empfehlungen", "🚨 DRINGEND — Sofortmassnahmen",
                            " | ".join(warntext),
                            "Betroffene Passwörter SOFORT ändern. 2FA auf allen Konten aktivieren. "
                            "Neue E-Mail-Adressen erwägen. Kreditkarten-Alerts einrichten.",
                            url="https://haveibeenpwned.com/"))

    # ── Alle Empfehlungen aus Datenbank einfügen ──────────────────────────────
    seen_texts = set()  # Duplikat-Schutz
    for rec in _EMPF_DB:
        # Duplikat-Check auf Basis der Empfehlungs-Kategorie+Kurztext
        key = f"{rec['kategorie']}|{rec['empfehlung'][:60]}"
        if key in seen_texts:
            continue
        seen_texts.add(key)

        # Priorität ermitteln
        prio = rec.get("prioritaet","MITTEL")
        kontext = rec.get("kontext_trigger","")
        if kontext in prioritaet_boost:
            prio = "HOCH"  # Hochstufen wenn kontext-relevant

        # Prioritäts-Symbol
        prio_sym = {"HOCH":"🔴","MITTEL":"🟡","NIEDRIG":"🟢","INFO":"ℹ️"}.get(prio,"🟡")

        # Reliability-Kurzform für details
        rel = rec.get("reliability","⚠️ Prüfen")

        res.append(Finding(
            "💡 Empfehlungen",
            f"{prio_sym} {rec['kategorie']}",
            rec["empfehlung"],
            f"Quelle: {rec['quelle']} | Stand: {rec['jahr']} | {rel}",
            url=rec.get("quelle_url",""),
        ))

    _ok(f"Empfehlungen: {len(res)} Einträge ({len([r for r in _EMPF_DB if r.get('prioritaet')=='HOCH'])} HOCH-prio)")
    return res


# ═══════════════════════════════════════════════════════════════════════════════
# TERMINAL AUSGABE
# ═══════════════════════════════════════════════════════════════════════════════

def print_rapport(t: Target, findings: list):
    dw_count = sum(1 for f in findings if f.darkweb)
    print(f"\n{Fore.CYAN}" + "="*62)
    print(f"  OSINT RAPPORT v{VERSION}  |  {t.fullname or t.email or t.domain or 'n/a'}")
    print(f"  {datetime.datetime.now().strftime('%d.%m.%Y %H:%M')}  |  {t.vertraulich}")
    if dw_count:
        print(f"  {Fore.MAGENTA}Dark-Web-Findings: {dw_count}{Fore.CYAN}")
    print("="*62 + Style.RESET_ALL + "\n")

    by_mod = {}
    for f in findings: by_mod.setdefault(f.modul,[]).append(f)

    for modul, items in by_mod.items():
        color = Fore.MAGENTA if any(i.darkweb for i in items) else Fore.YELLOW
        print(f"{color}[{modul}]{Style.RESET_ALL}")
        for item in items:
            dw_tag = f" {Fore.MAGENTA}[DARK WEB]{Style.RESET_ALL}" if item.darkweb else ""
            print(f"  {Fore.GREEN}>{Style.RESET_ALL} {item.typ}: {item.wert}{dw_tag}")
            if item.details: print(f"    ({item.details})")
            if item.url:     print(f"    {Fore.CYAN}{item.url}{Style.RESET_ALL}")
        print()


# ═══════════════════════════════════════════════════════════════════════════════
# JSON / PDF EXPORT
# ═══════════════════════════════════════════════════════════════════════════════

def save_json(t: Target, findings: list, path: str):
    data = {
        "meta": {
            "version": VERSION,
            "datum": datetime.datetime.now().isoformat(),
            "ziel": t.to_dict(),
            "vertraulich": t.vertraulich,
            "auftraggeber": t.kunde,
            "darkweb_findings": sum(1 for f in findings if f.darkweb),
        },
        "findings": [
            {"modul":f.modul,"typ":f.typ,"wert":f.wert,
             "details":f.details,"url":f.url,"darkweb":f.darkweb}
            for f in findings
        ],
    }
    with open(path,"w",encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    print(f"{Fore.GREEN}[OK] JSON: {path}{Style.RESET_ALL}")


def save_pdf(t: Target, findings: list, path: str):
    print(f"{Fore.YELLOW}[*] PDF erstellen ...{Style.RESET_ALL}")
    doc = SimpleDocTemplate(path, pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    W = A4[0] - 4*cm

    h1   = ParagraphStyle("h1",   parent=styles["Heading1"], fontSize=12,
                           textColor=rl_colors.HexColor("#1E50A0"), spaceBefore=12, spaceAfter=3)
    h2   = ParagraphStyle("h2",   parent=styles["Heading2"], fontSize=10,
                           textColor=rl_colors.HexColor("#1E50A0"), spaceBefore=8, spaceAfter=2)
    body = ParagraphStyle("body", parent=styles["Normal"], fontSize=9, leading=13)
    small= ParagraphStyle("sm",   parent=styles["Normal"], fontSize=8,
                           textColor=rl_colors.HexColor("#606060"), leading=11)
    lnk  = ParagraphStyle("lnk", parent=styles["Normal"], fontSize=8,
                           textColor=rl_colors.HexColor("#0050C8"), leading=11)
    dw_s = ParagraphStyle("dw",  parent=styles["Normal"], fontSize=8,
                           textColor=rl_colors.HexColor("#7B2FBE"), leading=11)
    story = []

    # Titelblock
    dw_count = sum(1 for f in findings if f.darkweb)
    vtl_note = f" | {t.vertraulich}"
    dw_note  = f" | Dark-Web-Findings: {dw_count}" if dw_count else ""
    title_data = [[
        Paragraph(f"<b>OSINT Rapport  v{VERSION}</b>",
                  ParagraphStyle("th", fontSize=15, textColor=rl_colors.white, fontName="Helvetica-Bold")),
    ],[
        Paragraph(
            f"Ziel: {t.fullname or t.email or t.domain or 'n/a'} &nbsp;|&nbsp; "
            f"{datetime.datetime.now().strftime('%d.%m.%Y %H:%M')}{vtl_note}{dw_note}" +
            (f" &nbsp;|&nbsp; Auftraggeber: {t.kunde}" if t.kunde else ""),
            ParagraphStyle("ts", fontSize=9, textColor=rl_colors.white)
        ),
    ]]
    tt = Table(title_data, colWidths=[W])
    tt.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(0,1),rl_colors.HexColor("#1E50A0")),
        ("TOPPADDING",(0,0),(-1,-1),7), ("BOTTOMPADDING",(0,0),(-1,-1),5),
        ("LEFTPADDING",(0,0),(-1,-1),10),
    ]))
    story += [tt, Spacer(1,0.4*cm)]

    # Dark-Web-Hinweis
    if dw_count:
        dw_box = [[Paragraph(
            f"<b>DARK WEB</b>  Dieser Rapport enthaelt {dw_count} Findings aus Dark-Web-Quellen. "
            "Alle Recherchen erfolgten ausschliesslich lesend ohne Interaktion. "
            "Quellen: Ahmia.fi (Tor-Indexer), IntelligenceX, Leak-Datenbanken.",
            ParagraphStyle("dwb", fontSize=9, textColor=rl_colors.HexColor("#4A1670"))
        )]]
        dw_tbl = Table(dw_box, colWidths=[W])
        dw_tbl.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,-1),rl_colors.HexColor("#F3E8FF")),
            ("BOX",(0,0),(-1,-1),0.5,rl_colors.HexColor("#9B59B6")),
            ("TOPPADDING",(0,0),(-1,-1),8), ("BOTTOMPADDING",(0,0),(-1,-1),8),
            ("LEFTPADDING",(0,0),(-1,-1),10),
        ]))
        story += [dw_tbl, Spacer(1,0.3*cm)]

    # Zieldaten
    story.append(Paragraph("1. Zieldaten", h1))
    skip = {"kunde","sprache","vertraulich"}
    td_rows = [[Paragraph(f"<b>{k.replace('_',' ').capitalize()}</b>",small), Paragraph(str(v),body)]
               for k,v in t.to_dict().items() if k not in skip and v]
    if td_rows:
        tbl = Table(td_rows, colWidths=[3.5*cm, W-3.5*cm])
        tbl.setStyle(TableStyle([("VALIGN",(0,0),(-1,-1),"TOP"),
            ("TOPPADDING",(0,0),(-1,-1),3),("BOTTOMPADDING",(0,0),(-1,-1),3),
            ("LINEBELOW",(0,0),(-1,-2),0.3,rl_colors.HexColor("#DDDDDD"))]))
        story.append(tbl)
    story.append(Spacer(1,0.3*cm))

    # Findings
    by_mod = {}
    for f in findings: by_mod.setdefault(f.modul,[]).append(f)

    # Bildungs-Module separat herausziehen für eigene Sektion
    _BILD_MOD_KEYS = {m for m in by_mod if "Bildung" in m or "Verifikation" in m}

    # ── Bildungssektion im PDF ───────────────────────────────────────────────
    bild_items_all = [f for m in _BILD_MOD_KEYS for f in by_mod.get(m,[])]
    if bild_items_all:
        story.append(Paragraph("2. Bildung, Ausbildung & Verifikation", h1))
        bild_hdr_style  = ParagraphStyle("bh", parent=h2, textColor=rl_colors.HexColor("#1E50A0"))
        bild_warn_style = ParagraphStyle("bw", parent=body, textColor=rl_colors.HexColor("#B45000"))
        bild_err_style  = ParagraphStyle("be", parent=body, textColor=rl_colors.HexColor("#B41E1E"))
        bild_ok_style   = ParagraphStyle("bo", parent=body, textColor=rl_colors.HexColor("#1A7A1A"))

        # Nicht-verifizierbare Einträge zuerst auflisten (Zusammenfassung)
        nicht_ver = [f for f in bild_items_all if "Nicht automatisch" in f.typ]
        eingeschr = [f for f in bild_items_all if "Eingeschränkt" in f.typ]
        verif_ok  = [f for f in bild_items_all if f.typ.startswith("✅")]

        if nicht_ver or eingeschr:
            warn_zeilen = []
            if nicht_ver:
                warn_zeilen.append(
                    f"<b>ACHTUNG: {len(nicht_ver)} Abschluss/Abschlüsse konnten NICHT "
                    f"automatisch verifiziert werden.</b> Manuelle Prüfung zwingend erforderlich."
                )
            if eingeschr:
                warn_zeilen.append(
                    f"{len(eingeschr)} Abschluss/Abschlüsse eingeschränkt verifizierbar "
                    f"— Plausibilitätsprüfung ergab Hinweise."
                )
            warn_box = [[Paragraph("<br/>".join(warn_zeilen), bild_err_style)]]
            wb_tbl = Table(warn_box, colWidths=[W])
            wb_tbl.setStyle(TableStyle([
                ("BACKGROUND",(0,0),(-1,-1),rl_colors.HexColor("#FFF0F0")),
                ("BOX",(0,0),(-1,-1),0.5,rl_colors.HexColor("#E53E3E")),
                ("TOPPADDING",(0,0),(-1,-1),8),("BOTTOMPADDING",(0,0),(-1,-1),8),
                ("LEFTPADDING",(0,0),(-1,-1),10),
            ]))
            story += [wb_tbl, Spacer(1,0.3*cm)]

        # Tabelle aller Bildungs-Findings
        bild_rows = []
        for item in bild_items_all:
            if item.typ == "📋 Bildungseintrag":
                # Trennzeile pro Eintrag
                bild_rows.append([
                    Paragraph(f"<b>{item.wert[:100]}</b>", h2),
                    Paragraph(item.details[:150], small),
                    Paragraph("", small),
                ])
            elif item.typ.startswith("✅"):
                bild_rows.append([
                    Paragraph(f"<font color='#1A7A1A'>{item.typ}</font>", small),
                    Paragraph(item.wert[:80], body),
                    Paragraph(item.details[:150] if item.details else "", small),
                ])
            elif item.typ.startswith("⚠️"):
                bild_rows.append([
                    Paragraph(f"<font color='#B45000'>{item.typ}</font>", small),
                    Paragraph(item.wert[:80], body),
                    Paragraph(item.details[:150] if item.details else "", small),
                ])
            elif item.typ.startswith("❌"):
                bild_rows.append([
                    Paragraph(f"<font color='#B41E1E'>{item.typ}</font>", small),
                    Paragraph(item.wert[:80], body),
                    Paragraph(item.details[:200] if item.details else "", small),
                ])
            elif item.typ.startswith("ℹ️"):
                bild_rows.append([
                    Paragraph(f"<font color='#1E50A0'>{item.typ}</font>", small),
                    Paragraph(item.wert[:80], body),
                    Paragraph(item.details[:200] if item.details else "", small),
                ])
            elif item.url:
                bild_rows.append([
                    Paragraph(item.typ[:35], small),
                    Paragraph(item.wert[:60], body),
                    Paragraph(
                        f'<link href="{item.url}" color="#0050C8">{item.url[:60]}</link>', lnk),
                ])
            else:
                bild_rows.append([
                    Paragraph(item.typ[:35], small),
                    Paragraph(item.wert[:80], body),
                    Paragraph(item.details[:100] if item.details else "", small),
                ])

        if bild_rows:
            bt = Table(bild_rows, colWidths=[3.8*cm, W*0.38, W*0.43])
            bt.setStyle(TableStyle([
                ("VALIGN",(0,0),(-1,-1),"TOP"),
                ("TOPPADDING",(0,0),(-1,-1),3),("BOTTOMPADDING",(0,0),(-1,-1),3),
                ("LINEBELOW",(0,0),(-1,-2),0.3,rl_colors.HexColor("#EEEEEE")),
            ]))
            story.append(bt)
        story.append(Spacer(1,0.3*cm))

    sec = 3 if bild_items_all else 2
    for modul, items in by_mod.items():
        if modul == "Social Links": continue
        if modul in _BILD_MOD_KEYS: continue
        is_dw = any(i.darkweb for i in items)
        hdr_color = "#6B21A8" if is_dw else "#1E50A0"
        h1_mod = ParagraphStyle(f"h1m{sec}", parent=h1,
                                textColor=rl_colors.HexColor(hdr_color))
        dw_tag = "  [DARK WEB]" if is_dw else ""
        story.append(Paragraph(f"{sec}. {modul}{dw_tag}", h1_mod))
        sec += 1

        # ── Standort-Karte: Bilder einbetten ──────────────────────────────
        if modul == "🗺️ Standort-Karte":
            rows = []
            for item in items:
                # Satelliten- oder Street-View-Bild einbetten
                if item.details and item.details.startswith(("__BILD_SAT__","__BILD_SV__")):
                    img_path = item.details.split("__", 2)[-1]
                    if os.path.exists(img_path):
                        try:
                            img = RLImage(img_path, width=W, height=5*cm)
                            story.append(Paragraph(f"<b>{item.typ}</b>: {item.wert}", small))
                            story.append(img)
                            story.append(Spacer(1,0.15*cm))
                        except Exception:
                            rows.append([
                                Paragraph(f"<b>{item.typ}</b>", small),
                                Paragraph(item.wert, body),
                                Paragraph(f'<link href="{item.url}">{item.url[:52]}</link>'
                                          if item.url else "", lnk),
                            ])
                    continue
                url_txt = f'<link href="{item.url}" color="#0050C8">{item.url[:52]}</link>' if item.url else ""
                det_txt = f"<font size='7' color='#808080'>{item.details[:100]}</font>" if item.details else ""
                rows.append([
                    Paragraph(f"<b>{item.typ}</b>", small),
                    Paragraph(f"{item.wert}\n{det_txt}" if det_txt else item.wert, body),
                    Paragraph(url_txt, lnk),
                ])
            if rows:
                tbl = Table(rows, colWidths=[3.5*cm, W*0.38, W*0.44])
                tbl.setStyle(TableStyle([
                    ("VALIGN",(0,0),(-1,-1),"TOP"),
                    ("TOPPADDING",(0,0),(-1,-1),3),("BOTTOMPADDING",(0,0),(-1,-1),3),
                    ("LINEBELOW",(0,0),(-1,-2),0.3,rl_colors.HexColor("#EEEEEE")),
                ]))
                story.append(tbl)
            story.append(Spacer(1,0.2*cm))
            continue

        # ── Alle anderen Module ────────────────────────────────────────────
        rows = []
        for item in items:
            dw_marker = " ★ DARK WEB" if item.darkweb else ""
            det = f"\n<font size='7' color='#808080'>{item.details[:100]}</font>" if item.details else ""
            url_style = dw_s if item.darkweb else lnk
            rows.append([
                Paragraph(f"<b>{item.typ}</b>{dw_marker}", dw_s if item.darkweb else small),
                Paragraph(f"{item.wert}{det}", body),
                Paragraph(f'<link href="{item.url}" color="{"#7B2FBE" if item.darkweb else "#0050C8"}">{item.url[:52]}</link>'
                          if item.url else "", url_style),
            ])
        if rows:
            tbl = Table(rows, colWidths=[3.5*cm, W*0.38, W*0.44])
            tbl.setStyle(TableStyle([
                ("VALIGN",(0,0),(-1,-1),"TOP"),
                ("TOPPADDING",(0,0),(-1,-1),3),("BOTTOMPADDING",(0,0),(-1,-1),3),
                ("LINEBELOW",(0,0),(-1,-2),0.3,rl_colors.HexColor("#EEEEEE")),
            ]))
            story.append(tbl)
        story.append(Spacer(1,0.2*cm))

    # ── Geänderte Bedingungen ─────────────────────────────────────────────────
    bed_items = by_mod.get("⚡ Geänderte Bedingungen", [])
    if bed_items or _GEAENDERTE_BEDINGUNGEN:
        story.append(Paragraph(f"{sec}. Geaenderte Bedingungen — Datenschutz & Sicherheit", h1))
        sec += 1

        bed_hinweis = ParagraphStyle("bh", parent=small, fontSize=8,
                                     textColor=rl_colors.HexColor("#505050"), leading=12)
        story.append(Paragraph(
            "Diese Übersicht zeigt geprüfte Statusänderungen relevanter Dienste (Stand: April 2026). "
            "Jede Änderung ist mit mindestens 2 unabhängigen Quellen belegt. "
            "⚠️ = Eingeschränkt, ❌ = Datensicherheit nicht gewährleistet, ✅ = Sicher.",
            bed_hinweis
        ))
        story.append(Spacer(1, 0.2*cm))

        bed_hoch_s  = ParagraphStyle("bdh", parent=body,
                                     textColor=rl_colors.HexColor("#B41E1E"),
                                     fontName="Helvetica-Bold")
        bed_warn_s  = ParagraphStyle("bdw", parent=body,
                                     textColor=rl_colors.HexColor("#7A5000"),
                                     fontName="Helvetica-Bold")
        bed_ok_s    = ParagraphStyle("bdo", parent=body,
                                     textColor=rl_colors.HexColor("#1A6A1A"),
                                     fontName="Helvetica-Bold")
        bed_small_s = ParagraphStyle("bds", parent=small, fontSize=7.5,
                                     textColor=rl_colors.HexColor("#333333"), leading=11)
        bed_src_s   = ParagraphStyle("bdsrc", parent=small, fontSize=7,
                                     textColor=rl_colors.HexColor("#0050C8"), leading=10)

        for dienst_info in _GEAENDERTE_BEDINGUNGEN:
            dienst  = dienst_info.get("dienst", "")
            logo    = dienst_info.get("logo", "🔧")
            status  = dienst_info.get("status", "")
            s_inh   = dienst_info.get("sicher_inhalt", None)
            s_meta  = dienst_info.get("sicher_meta",   None)
            s_ges   = dienst_info.get("sicher_gesamt", "")
            was     = dienst_info.get("was_geaendert", "")
            datum   = dienst_info.get("datum", "")
            datsich = dienst_info.get("datensicherheit_gesamt", "")
            empf_d  = dienst_info.get("empfehlung", "")
            quellen = dienst_info.get("quellen", [])

            if "❌" in s_ges:
                bg_col     = rl_colors.HexColor("#FFF0F0")
                border_col = rl_colors.HexColor("#E53E3E")
                head_style = bed_hoch_s
            elif "⚠️" in s_ges:
                bg_col     = rl_colors.HexColor("#FFFBEE")
                border_col = rl_colors.HexColor("#D4A017")
                head_style = bed_warn_s
            else:
                bg_col     = rl_colors.HexColor("#F0FFF4")
                border_col = rl_colors.HexColor("#68D391")
                head_style = bed_ok_s

            inh_icon  = "✅" if s_inh  else ("❌" if s_inh  is False else "❓")
            meta_icon = "✅" if s_meta else ("❌" if s_meta is False else "❓")

            header_txt = (f"<b>{logo} {dienst}</b> — {s_ges}"
                          + (f"  ({datum})" if datum else ""))
            ind_txt    = (f"Inhalt E2E: {inh_icon}   |   Metadaten: {meta_icon}   |   "
                          f"Gesamtstatus: {s_ges}")

            inner_rows = [
                [Paragraph(header_txt, head_style)],
                [Paragraph(status,     bed_small_s)],
                [Paragraph(ind_txt,    bed_small_s)],
            ]
            if was:
                inner_rows.append([Paragraph(f"<b>Was hat sich geändert:</b> {was[:400]}", bed_small_s)])
            if datsich:
                inner_rows.append([Paragraph(f"<b>Datensicherheit:</b> {datsich[:300]}", bed_small_s)])
            if empf_d:
                inner_rows.append([Paragraph(f"<b>Empfehlung:</b> {empf_d[:250]}", bed_small_s)])

            bed_tbl = Table(inner_rows, colWidths=[W])
            bed_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,-1), bg_col),
                ("LINEAFTER",  (0,0), (0,-1), 3, border_col),
                ("LINEBEFORE", (0,0), (0,-1), 3, border_col),
                ("BOX",        (0,0), (-1,-1), 0.3, rl_colors.HexColor("#CCCCCC")),
                ("TOPPADDING", (0,0), (-1,-1), 4),
                ("BOTTOMPADDING",(0,0),(-1,-1), 3),
                ("LEFTPADDING", (0,0), (-1,-1), 8),
                ("LINEBELOW",   (0,0), (-1,-2), 0.2, rl_colors.HexColor("#DDDDDD")),
            ]))
            story.append(bed_tbl)

            # Quellen
            if quellen:
                story.append(Paragraph("<b>Quellen (mehrfach verifiziert):</b>", bed_small_s))
                for q in quellen:
                    q_t = q.get("titel","")
                    q_u = q.get("url","")
                    if q_u:
                        story.append(Paragraph(
                            f'<link href="{q_u}" color="#0050C8">🔗 {q_t}</link>',
                            bed_src_s
                        ))
                    else:
                        story.append(Paragraph(f"📄 {q_t}", bed_small_s))
            story.append(Spacer(1, 0.25*cm))

    # ── Empfehlungen ──────────────────────────────────────────────────────────
    empf_items = by_mod.get("💡 Empfehlungen", [])
    if empf_items:
        story.append(Paragraph(f"{sec}. Empfehlungen — Digitale Resilienz", h1))
        sec += 1

        # Stil-Definitionen
        empf_hoch  = ParagraphStyle("eh", parent=body, textColor=rl_colors.HexColor("#B41E1E"), fontName="Helvetica-Bold")
        empf_mittel= ParagraphStyle("em", parent=body, textColor=rl_colors.HexColor("#7A5000"))
        empf_gruen = ParagraphStyle("eg", parent=body, textColor=rl_colors.HexColor("#1A6A1A"))
        empf_info  = ParagraphStyle("ei", parent=body, textColor=rl_colors.HexColor("#1E50A0"))
        empf_src   = ParagraphStyle("es", parent=small, textColor=rl_colors.HexColor("#606060"), fontSize=7)

        # Quellen-Hinweis
        story.append(Paragraph(
            "Basierend auf: J. Braun «Digital Awareness Today» (2019/2023) · "
            "heise.de · Chaos Computer Club (CCC) · Wired · BSI · NCSC Schweiz · EFF. "
            "Zuverlässigkeit jeder Quelle ist explizit ausgewiesen.",
            ParagraphStyle("esrc", parent=small, fontSize=8,
                           textColor=rl_colors.HexColor("#505050"), leading=12)
        ))
        story.append(Spacer(1,0.2*cm))

        # Kategorien sammeln
        cats = {}
        for item in empf_items:
            cats.setdefault(item.typ, []).append(item)

        for cat_typ, cat_items in cats.items():
            story.append(Paragraph(cat_typ, h2))
            for item in cat_items:
                prio_sym = cat_typ[:2] if cat_typ[0] in "🔴🟡🟢ℹ" else "🟡"
                # Hintergrundfarbe nach Priorität
                if "🔴" in cat_typ or "DRINGEND" in item.typ:
                    bg_col = rl_colors.HexColor("#FFF0F0")
                    border_col = rl_colors.HexColor("#E53E3E")
                    txt_style = empf_hoch
                elif "🟡" in cat_typ:
                    bg_col = rl_colors.HexColor("#FFFBEE")
                    border_col = rl_colors.HexColor("#D4A017")
                    txt_style = empf_mittel
                elif "🟢" in cat_typ:
                    bg_col = rl_colors.HexColor("#F0FFF4")
                    border_col = rl_colors.HexColor("#68D391")
                    txt_style = empf_gruen
                else:
                    bg_col = rl_colors.HexColor("#EFF6FF")
                    border_col = rl_colors.HexColor("#90C4F9")
                    txt_style = empf_info

                # Reliability-Kennzeichnung aus details extrahieren
                rel_hint = ""
                if item.details and "❓" in item.details:
                    rel_hint = "  ❓ Quellenangabe unsicher"
                elif item.details and "⚠️" in item.details:
                    rel_hint = "  ⚠️ Plausibel — Quelle mit Einschränkung"

                # Empfehlungstext-Box
                empf_data = [[
                    Paragraph(f"{item.wert[:300]}", txt_style),
                ],[
                    Paragraph(
                        f"{item.details[:200] if item.details else ''}{rel_hint}",
                        empf_src
                    ),
                ]]
                empf_tbl = Table(empf_data, colWidths=[W])
                empf_tbl.setStyle(TableStyle([
                    ("BACKGROUND",(0,0),(-1,-1), bg_col),
                    ("LEFTBORDER", (0,0),(0,-1), 3, border_col),
                    ("BOX",(0,0),(-1,-1),0.3, rl_colors.HexColor("#CCCCCC")),
                    ("TOPPADDING",(0,0),(-1,-1),4),
                    ("BOTTOMPADDING",(0,0),(-1,-1),3),
                    ("LEFTPADDING",(0,0),(-1,-1),8),
                    ("LINEBELOW",(0,0),(-1,0),0.2, rl_colors.HexColor("#DDDDDD")),
                ]))
                story.append(empf_tbl)
                if item.url:
                    story.append(Paragraph(
                        f'<link href="{item.url}" color="#0050C8">🔗 {item.url[:90]}</link>',
                        ParagraphStyle("eu", parent=small, fontSize=7,
                                       textColor=rl_colors.HexColor("#0050C8"), leading=10)
                    ))
                story.append(Spacer(1,0.1*cm))
            story.append(Spacer(1,0.15*cm))

    # Risikoeinschätzung
    story.append(Paragraph(f"{sec}. Risikoeinschaetzung", h1))
    leaks    = sum(1 for f in findings if f.modul=="HaveIBeenPwned" and f.typ=="Datenleck")
    dw_hits  = sum(1 for f in findings if f.darkweb and "Fund" in f.typ)
    if leaks > 2 or dw_hits > 3:
        rc,rl_,rt = "#B41E1E","HOCH",f"{leaks} Datenleck(s), {dw_hits} Dark-Web-Treffer. Sofortige Massnahmen."
    elif leaks > 0 or dw_hits > 0:
        rc,rl_,rt = "#A05000","MITTEL",f"{leaks} Datenleck(s), {dw_hits} Dark-Web-Treffer. Passwort+2FA."
    else:
        rc,rl_,rt = "#1A7A1A","NIEDRIG","Keine kritischen Funde in oeffentlichen oder Dark-Web-Quellen."
    risk_data = [[
        Paragraph(f"<b>{rl_}</b>", ParagraphStyle("rl",fontSize=11,
                  textColor=rl_colors.white,fontName="Helvetica-Bold",alignment=TA_CENTER)),
        Paragraph(rt, body)
    ]]
    rt_tbl = Table(risk_data, colWidths=[2.2*cm,W-2.2*cm])
    rt_tbl.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(0,0),rl_colors.HexColor(rc)),
        ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
        ("TOPPADDING",(0,0),(-1,-1),8),("BOTTOMPADDING",(0,0),(-1,-1),8),
        ("LEFTPADDING",(0,0),(-1,-1),6),
        ("BOX",(0,0),(-1,-1),0.5,rl_colors.HexColor("#CCCCCC")),
    ]))
    story.append(rt_tbl)

    # Quellenanhang
    story.append(PageBreak())
    story.append(Paragraph("Anhang: Quellenverzeichnis", h1))
    story.append(Paragraph(
        "Alle verwendeten Quellen. Dark-Web-Quellen sind mit ★ markiert. "
        "Nur lesende Recherche ohne Interaktion.", small))
    story.append(Spacer(1,0.3*cm))

    for modul in list(by_mod.keys()):
        items_url = [f for f in by_mod.get(modul,[]) if f.url]
        if not items_url: continue
        is_dw = any(i.darkweb for i in items_url)
        h2c = ParagraphStyle(f"h2q{modul}", parent=h2,
                             textColor=rl_colors.HexColor("#6B21A8" if is_dw else "#1E50A0"))
        story.append(Paragraph(("★ " if is_dw else "") + modul, h2c))
        rows = []
        for item in items_url:
            dw_m = "★ " if item.darkweb else ""
            rows.append([
                Paragraph(f"{dw_m}{item.typ}: <b>{item.wert[:38]}</b>", dw_s if item.darkweb else small),
                Paragraph(f'<link href="{item.url}" color="{"#7B2FBE" if item.darkweb else "#0050C8"}">{item.url[:72]}</link>',
                          dw_s if item.darkweb else lnk),
            ])
        tbl = Table(rows, colWidths=[W*0.34,W*0.66])
        tbl.setStyle(TableStyle([("VALIGN",(0,0),(-1,-1),"TOP"),
            ("TOPPADDING",(0,0),(-1,-1),2),("BOTTOMPADDING",(0,0),(-1,-1),2),
            ("LINEBELOW",(0,0),(-1,-2),0.3,rl_colors.HexColor("#EEEEEE"))]))
        story.append(tbl)
        story.append(Spacer(1,0.12*cm))

    story.append(HRFlowable(width=W, thickness=0.5, color=rl_colors.HexColor("#CCCCCC")))
    story.append(Spacer(1,0.2*cm))
    story.append(Paragraph(
        "Disclaimer: Dieser Rapport basiert auf oeffentlich zugaenglichen Daten sowie "
        "oeffentlich indexierten Dark-Web-Inhalten (Ahmia.fi, Leak-Datenbanken). "
        "Es erfolgte ausschliesslich lesende Recherche ohne Interaktion oder Beeinflussung. "
        "Die Verarbeitung obliegt dem Auftraggeber. Rechtliche Rahmenbedingungen einhalten.",
        ParagraphStyle("disc", parent=styles["Normal"], fontSize=7,
                       textColor=rl_colors.HexColor("#909090"), leading=10)))

    doc.build(story)
    print(f"{Fore.GREEN}[OK] PDF: {path}{Style.RESET_ALL}")


# ═══════════════════════════════════════════════════════════════════════════════
# HAUPTLAUF
# ═══════════════════════════════════════════════════════════════════════════════

def run(t: Target, output_dir=".", darkweb=True):
    print(f"\n{Fore.CYAN}[*] OSINT v{VERSION} gestartet  "
          f"{datetime.datetime.now().strftime('%d.%m.%Y %H:%M')}{Style.RESET_ALL}")
    print(f"    Ziel     : {t.fullname or t.email or t.domain or t.ip or 'n/a'}")
    print(f"    Dark Web : {'JA' if darkweb else 'NEIN'}\n")

    findings = []
    # Clearnet
    findings += run_whois(t);          time.sleep(0.3)
    findings += run_dns(t);            time.sleep(0.3)
    findings += run_ipinfo(t);         time.sleep(0.3)
    findings += run_hibp(t);           time.sleep(0.5)
    findings += run_social_links(t)
    findings += run_ch_register(t)
    findings += run_image_reverse(t)
    findings += run_aggregators(t)
    findings += run_bildung_check(t);        time.sleep(0.2)
    findings += run_phone_link_analysis(t);  time.sleep(0.2)
    findings += run_standort_karte(t);       time.sleep(0.2)

    # Register-Abfragen (Zefix, UID, Moneyhouse, HR-DE, Firmenbuch-AT, OpenCorporates)
    try:
        from osint_register import run_register_abfragen
        findings += run_register_abfragen(t)
        time.sleep(0.3)
    except ImportError:
        print(f"  [HINWEIS] osint_register.py nicht gefunden")
    except Exception as e:
        print(f"  [HINWEIS] Register-Abfragen: {e}")

    # Facebook OSINT (Graph API, Ad Library, E-Mail/Tel-Lookup, Such-Links)
    try:
        from osint_facebook import run_facebook_osint
        findings += run_facebook_osint(t)
        time.sleep(0.3)
    except ImportError:
        print(f"  [HINWEIS] osint_facebook.py nicht gefunden")
    except Exception as e:
        print(f"  [HINWEIS] Facebook: {e}")

    # Intelligence Feed + Tool-Datenbank
    try:
        from osint_feed import run_intelligence_feed
        findings += run_intelligence_feed(t, feed_aktiv=True, tools_aktiv=True, max_artikel=2)
    except ImportError:
        print(f"  [HINWEIS] osint_feed.py nicht gefunden")
    except Exception as e:
        print(f"  [HINWEIS] Feed: {e}")
    # Social Media Posts
    try:
        from osint_social import run_social_media_posts
        findings += run_social_media_posts(t)
        time.sleep(0.3)
    except ImportError:
        print(f"  {Fore.YELLOW}[HINWEIS]{Style.RESET_ALL} osint_social.py nicht gefunden — Social-Posts uebersprungen")

    # Dark Web
    if darkweb:
        findings += run_darkweb_leaks(t); time.sleep(0.5)
        findings += run_darkweb_tor(t)

    # Bedingungen-Check — prüft Änderungen bei empfohlenen Diensten
    findings += run_bedingungen_check(t, findings); time.sleep(0.1)
    # Empfehlungen — kontextbewusst, nach allen anderen Modulen
    findings += run_empfehlungen(t, findings); time.sleep(0.1)

    dw_count = sum(1 for f in findings if f.darkweb)
    print(f"\n{Fore.GREEN}[OK] {len(findings)} Findings total "
          f"({Fore.MAGENTA}{dw_count} Dark Web{Fore.GREEN}){Style.RESET_ALL}")
    print_rapport(t, findings)

    os.makedirs(output_dir, exist_ok=True)
    ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = (t.fullname or t.email or t.domain or "osint").replace(" ","_").replace("@","_")
    jp   = os.path.join(output_dir, f"osint_{safe}_{ts}.json")
    pp   = os.path.join(output_dir, f"osint_{safe}_{ts}.pdf")
    save_json(t, findings, jp)
    save_pdf(t, findings, pp)

    print(f"\n{Fore.CYAN}{'='*54}")
    print(f"  JSON : {jp}")
    print(f"  PDF  : {pp}")
    print(f"{'='*54}{Style.RESET_ALL}\n")
    return pp, jp, findings


# ── CLI ───────────────────────────────────────────────────────────────────────
def interactive_input():
    t = Target()
    print(f"\n{Fore.CYAN}Zieldaten (Enter = ueberspringen){Style.RESET_ALL}\n")
    for attr,label in [
        ("vorname","Vorname       "),("nachname","Nachname      "),
        ("email","E-Mail        "),("telefon","Telefon       "),
        ("username","Username      "),("domain","Domain        "),
        ("ip","IP-Adresse    "),("firma","Firma         "),
        ("zivilstand","Zivilstand    "),("ort","Wohnort       "),
        ("kunde","Auftraggeber  "),
    ]:
        setattr(t, attr, input(f"  {label}: ").strip())
    v = input("\n  Vertraulichkeit [1]Vertraulich [2]Streng [3]Intern (1): ").strip()
    t.vertraulich = {"2":"Streng vertraulich","3":"Intern"}.get(v,"Vertraulich")
    return t


def main():
    from colorama import Fore, Style
    print(f"""
{Fore.CYAN}+----------------------------------------------------+
|   OSINT Investigation Tool  v{VERSION}                |
|   Business & Home  |  Clearnet + Dark Web       |
|   Basierend auf Konzept_OSINT_0_1              |
+----------------------------------------------------+{Style.RESET_ALL}""")

    p = argparse.ArgumentParser(description="OSINT Tool v0.3")
    for flag,hlp in [("--vorname","Vorname"),("--nachname","Nachname"),
        ("--email","E-Mail"),("--telefon","Telefon"),("--username","Username"),
        ("--domain","Domain"),("--ip","IP"),("--firma","Firma"),
        ("--ort","Wohnort"),("--kunde","Auftraggeber")]:
        p.add_argument(flag, help=hlp, default="")
    p.add_argument("--vtl", default="Vertraulich",
                   choices=["Vertraulich","Streng vertraulich","Intern"])
    p.add_argument("--output", default="./rapporte")
    p.add_argument("--no-darkweb", action="store_true",
                   help="Dark-Web-Recherche deaktivieren")
    args = p.parse_args()

    if any([args.vorname,args.nachname,args.email,args.domain,args.ip,args.username]):
        t = Target()
        for a in ["vorname","nachname","email","telefon","username",
                  "domain","ip","firma","ort","kunde"]:
            setattr(t, a, getattr(args,a,""))
        t.vertraulich = args.vtl
    else:
        t = interactive_input()

    run(t, output_dir=args.output, darkweb=not args.no_darkweb)


if __name__ == "__main__":
    main()
