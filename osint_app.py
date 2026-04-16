"""
OSINT Investigation Tool v0.3 - Web Interface
Streamlit App  |  Basierend auf Konzept_OSINT_0_1

Starten:
  pip install streamlit
  streamlit run osint_app.py

Oeffentlich hosten (kostenlos):
  https://streamlit.io/cloud  -> GitHub-Repo verbinden -> Deploy
"""

import streamlit as st
from urllib.parse import quote
import sys, os, datetime, tempfile, json

# osint_core.py muss im selben Ordner liegen
sys.path.insert(0, os.path.dirname(__file__))
from osint_core import Target, run, VERSION, Finding

# Token-System
try:
    from osint_tokens import validate_token, use_token
    TOKEN_SYSTEM_AKTIV = False
except ImportError:
    TOKEN_SYSTEM_AKTIV = False  # Fallback: Tool ohne Bezahlschranke nutzbar

# ── Seitenkonfiguration ───────────────────────────────────────────────────────
st.set_page_config(
    page_title="OSINT Investigation Tool",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── CSS ───────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
  .main-header {
    background: linear-gradient(135deg, #1E50A0 0%, #0D3070 100%);
    color: white;
    padding: 1.5rem 2rem;
    border-radius: 10px;
    margin-bottom: 1.5rem;
  }
  .main-header h1 { color: white; margin: 0; font-size: 1.8rem; }
  .main-header p  { color: #B8D4FF; margin: 0.3rem 0 0; font-size: 0.9rem; }

  .finding-card {
    background: #F8FAFF;
    border: 1px solid #D0E0FF;
    border-left: 4px solid #1E50A0;
    border-radius: 6px;
    padding: 0.75rem 1rem;
    margin: 0.4rem 0;
  }
  .finding-card.darkweb {
    background: #FAF0FF;
    border-color: #D8A0F0;
    border-left-color: #7B2FBE;
  }
  .risk-high   { background:#FFF0F0; border:1px solid #F5C6CB; border-radius:8px; padding:1rem; }
  .risk-medium { background:#FFF8E8; border:1px solid #FFE08A; border-radius:8px; padding:1rem; }
  .risk-low    { background:#F0FFF4; border:1px solid #A8D5B5; border-radius:8px; padding:1rem; }

  .dw-badge {
    background: #7B2FBE; color: white;
    font-size: 0.7rem; padding: 2px 7px;
    border-radius: 10px; margin-left: 6px;
  }
  .stat-box {
    background: white; border: 1px solid #E2E8F0;
    border-radius: 8px; padding: 1rem;
    text-align: center;
  }
  .stat-box .number { font-size: 2rem; font-weight: 700; color: #1E50A0; }
  .stat-box .label  { font-size: 0.8rem; color: #64748B; }
  .stat-box.dw .number { color: #7B2FBE; }

  /* ── Token Gate ── */
  .token-gate-wrap {
    max-width: 460px;
    margin: 50px auto 0;
  }
  .token-gate-box {
    background: white;
    border: 1px solid #E2E8F0;
    border-radius: 16px;
    padding: 44px 36px 36px;
    text-align: center;
    box-shadow: 0 8px 40px rgba(0,0,0,0.07);
  }
  .tg-icon  { font-size: 50px; margin-bottom: 14px; }
  .tg-title { color: #0D3070; margin: 0 0 8px; font-size: 1.35rem; font-weight: 700; }
  .tg-sub   { color: #64748B; font-size: 0.88rem; margin: 0 0 26px; line-height: 1.5; }
  .pakete-grid {
    display: flex; gap: 10px; justify-content: center;
    flex-wrap: wrap; margin: 0 0 28px;
  }
  .paket-item {
    background: #F0F4FF; border: 1px solid #C7D7F5;
    border-radius: 10px; padding: 10px 14px;
    font-size: 0.8rem; color: #1E50A0; text-align: center;
  }
  .paket-item strong { display: block; font-size: 1rem; font-weight: 700; }
  .buy-links { display: flex; flex-direction: column; gap: 8px; margin-top: 6px; }
  .buy-btn {
    display: block; color: white; padding: 11px 20px;
    border-radius: 8px; text-align: center;
    text-decoration: none; font-weight: 600; font-size: 0.88rem;
  }
  .buy-btn.basis  { background: #1E50A0; }
  .buy-btn.profi  { background: #0D3070; }
  .buy-btn.abo    { background: #6B21A8; }
  .token-badge {
    background: #F0FFF4; border: 1px solid #A8D5B5;
    border-radius: 8px; padding: 10px 12px; font-size: 0.8rem;
    color: #166534; margin-top: 12px;
  }
</style>
""", unsafe_allow_html=True)

# ── Header ────────────────────────────────────────────────────────────────────
st.markdown(f"""
<div class="main-header">
  <h1>🔍 OSINT Investigation Tool</h1>
  <p>v{VERSION} &nbsp;|&nbsp; Business & Home &nbsp;|&nbsp;
     Nur oeffentlich zugaengliche Daten &nbsp;|&nbsp;
     Basierend auf Konzept_OSINT_0_1</p>
</div>
""", unsafe_allow_html=True)

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("### ⚙️ Einstellungen")
    vertraulich = st.selectbox("Vertraulichkeitsstufe",
        ["Vertraulich", "Streng vertraulich", "Intern"])
    kunde = st.text_input("Auftraggeber / Kunde")
    sprache = st.selectbox("Rapport-Sprache", ["Deutsch", "Englisch", "Franzoesisch"])
    darkweb_aktiv = st.checkbox("🌑 Dark-Web-Recherche aktivieren", value=True)

    if darkweb_aktiv:
        st.info("**Dark Web Schicht 1** (kein Tor noetig): IntelligenceX, LeakIX, Dehashed-Links\n\n"
                "**Dark Web Schicht 2** (Tor benoetigt): Ahmia.fi .onion-Suche\n\n"
                "Tor installieren: [torproject.org](https://www.torproject.org/)")

    st.divider()
    st.markdown("### ℹ️ Rechtlicher Hinweis")
    st.caption(
        "Nur oeffentlich zugaengliche Daten. "
        "Keine Interaktion oder Beeinflussung. "
        "Rechtliche Rahmenbedingungen einhalten."
    )
    st.divider()
    st.markdown(f"OSINT Tool v{VERSION}")

    # Token-Badge in Sidebar
    if TOKEN_SYSTEM_AKTIV and st.session_state.get("token_validiert"):
        info = st.session_state.token_info
        st.markdown(f"""
        <div class="token-badge">
        ✅ <b>Token aktiv</b><br>
        Paket: {info['paket']}<br>
        Rapporte: {info['rapporte_rest']} / {info['rapporte_total']} übrig<br>
        Gültig bis: {info['gueltig_bis']}
        </div>
        """, unsafe_allow_html=True)

# ── Token Gate ───────────────────────────────────────────────────────────────
if TOKEN_SYSTEM_AKTIV:

    # Session State vorbereiten
    if "token_validiert" not in st.session_state:
        st.session_state.token_validiert = False
    if "token_info" not in st.session_state:
        st.session_state.token_info = {}
    if "token_wert" not in st.session_state:
        st.session_state.token_wert = ""

    # Token aus URL lesen (z.B. wenn Kunde auf Link klickt)
    url_token = st.query_params.get("token", "")
    if url_token and not st.session_state.token_validiert:
        result = validate_token(url_token)
        if result["ok"]:
            st.session_state.token_validiert = True
            st.session_state.token_info      = result["info"]
            st.session_state.token_wert      = url_token

    # Wenn nicht validiert → Bezahlseite zeigen, Rest der App blockieren
    if not st.session_state.token_validiert:
        st.markdown("""
        <div class="token-gate-wrap">
        <div class="token-gate-box">
          <div class="tg-icon">🔐</div>
          <div class="tg-title">Zugang mit Token</div>
          <div class="tg-sub">
            Geben Sie Ihren Token ein — Sie erhalten ihn nach der Bezahlung
            automatisch per E-Mail.
          </div>
          <div class="pakete-grid">
            <div class="paket-item"><strong>CHF 180</strong>Basis · 1 Rapport</div>
            <div class="paket-item"><strong>CHF 350</strong>Profi · Firma</div>
            <div class="paket-item"><strong>CHF 700</strong>Abo · 5×</div>
          </div>
        </div>
        </div>
        """, unsafe_allow_html=True)

        # Eingabefeld zentriert
        _, col_m, _ = st.columns([1, 2, 1])
        with col_m:
            token_eingabe = st.text_input(
                "Token",
                placeholder="OST-XXXX-XXXX-XXXX",
                value=url_token,
                label_visibility="collapsed",
            )
            if st.button("→ Zugang freischalten", use_container_width=True, type="primary"):
                if token_eingabe.strip():
                    result = validate_token(token_eingabe.strip())
                    if result["ok"]:
                        st.session_state.token_validiert = True
                        st.session_state.token_info      = result["info"]
                        st.session_state.token_wert      = token_eingabe.strip()
                        st.rerun()
                    else:
                        st.error(f"❌ {result['fehler']}")
                else:
                    st.warning("Bitte Token eingeben.")

            st.divider()
            st.markdown("**Noch kein Token? Jetzt kaufen:**")
            # ↓ Stripe-Links hier nach Kauf eintragen
            st.markdown("""
            <div class="buy-links">
              <a class="buy-btn basis" href="https://buy.stripe.com/REPLACE_LINK_BASIS" target="_blank">
                Basis kaufen — CHF 180 (1 Rapport)
              </a>
              <a class="buy-btn profi" href="https://buy.stripe.com/REPLACE_LINK_PROFI" target="_blank">
                Profi kaufen — CHF 350 (Firma)
              </a>
              <a class="buy-btn abo" href="https://buy.stripe.com/REPLACE_LINK_ABO5" target="_blank">
                Abo kaufen — CHF 700 (5 Rapporte)
              </a>
            </div>
            """, unsafe_allow_html=True)

        st.stop()  # App hier stoppen — niemand kommt weiter ohne Token

# ── Eingabe-Tabs ──────────────────────────────────────────────────────────────
tab_eingabe, tab_info = st.tabs(["🎯 Zieldaten", "📖 Anleitung"])

with tab_eingabe:

    # ── BLOCK 1: Persönliche Daten ──────────────────────────────────────────
    st.markdown("#### 👤 Persönliche Daten")
    col1, col2, col3 = st.columns(3)
    with col1:
        vorname    = st.text_input("Vorname",   placeholder="Max")
        geburtsdatum = st.text_input("Geburtsdatum", placeholder="01.01.1980")
        nationalitaet = st.selectbox("Nationalität",
            ["(nicht angegeben)","Schweiz 🇨🇭","Deutschland 🇩🇪","Österreich 🇦🇹",
             "Frankreich 🇫🇷","Italien 🇮🇹","USA 🇺🇸","UK 🇬🇧","Andere"])
    with col2:
        nachname   = st.text_input("Nachname",  placeholder="Mustermann")
        zivilstand = st.selectbox("Zivilstand",
            ["(nicht angegeben)","ledig","verheiratet","geschieden","verwitwet","getrennt"])
        land = st.selectbox("Wohnsitzland",
            ["(nicht angegeben)","Schweiz 🇨🇭","Deutschland 🇩🇪","Österreich 🇦🇹",
             "Frankreich 🇫🇷","Italien 🇮🇹","USA 🇺🇸","UK 🇬🇧","Andere"])
    with col3:
        geschlecht = st.selectbox("Geschlecht",
            ["(nicht angegeben)","männlich","weiblich","divers"])
        beruf      = st.text_input("Beruf",     placeholder="Informatiker")
        sprache_ziel = st.multiselect("Sprachen",
            ["Deutsch","Englisch","Französisch","Italienisch","Spanisch","Chinesisch","Japanisch"],
            default=[])

    st.divider()

    # ── BLOCK 2: Adressen ──────────────────────────────────────────────────
    st.markdown("#### 🏠 Adressen")
    col_priv, col_biz = st.columns(2)
    with col_priv:
        st.markdown("**Privatadresse**")
        priv_strasse = st.text_input("Strasse + Nr. (Privat)", placeholder="Musterstrasse 12")
        col_plz1, col_ort1 = st.columns([1,2])
        with col_plz1:
            priv_plz = st.text_input("PLZ (Privat)", placeholder="8001")
        with col_ort1:
            priv_ort = st.text_input("Ort (Privat)", placeholder="Zürich")
        priv_land = st.selectbox("Land (Privat)",
            ["(nicht angegeben)","Schweiz 🇨🇭","Deutschland 🇩🇪","Österreich 🇦🇹","Andere"])

    with col_biz:
        st.markdown("**Geschäftsadresse**")
        biz_strasse = st.text_input("Strasse + Nr. (Geschäft)", placeholder="Bahnhofstrasse 1")
        col_plz2, col_ort2 = st.columns([1,2])
        with col_plz2:
            biz_plz = st.text_input("PLZ (Geschäft)", placeholder="8001")
        with col_ort2:
            biz_ort = st.text_input("Ort (Geschäft)", placeholder="Zürich")
        biz_land = st.selectbox("Land (Geschäft)",
            ["(nicht angegeben)","Schweiz 🇨🇭","Deutschland 🇩🇪","Österreich 🇦🇹","Andere"])

    st.divider()

    # ── BLOCK 3: Kinder ────────────────────────────────────────────────────
    st.markdown("#### 👶 Kinder")
    anzahl_kinder = st.selectbox("Anzahl Kinder", ["0","1","2","3","4","5+"])
    kinder = []
    if anzahl_kinder not in ["0"]:
        n = min(int(anzahl_kinder.replace("+","5")), 5)
        kind_cols = st.columns(n)
        for i, kcol in enumerate(kind_cols):
            with kcol:
                st.markdown(f"**Kind {i+1}**")
                k_name    = st.text_input(f"Name Kind {i+1}",    key=f"k_name_{i}",    placeholder="Anna")
                k_geb     = st.text_input(f"Geburtsjahr {i+1}",  key=f"k_geb_{i}",     placeholder="2010")
                k_geschl  = st.selectbox(f"Geschlecht {i+1}",    key=f"k_geschl_{i}",
                                options=["(n/a)","weiblich ♀","männlich ♂"])
                if k_name or k_geb:
                    kinder.append({
                        "name": k_name,
                        "geburtsjahr": k_geb,
                        "geschlecht": k_geschl.replace("(n/a)","")
                    })

    st.divider()

    # ── BLOCK 4: Kontaktdaten ──────────────────────────────────────────────
    st.markdown("#### 📞 Kontaktdaten")
    col_tel, col_mail = st.columns(2)
    with col_tel:
        st.markdown("**Telefon**")
        mobil_nr   = st.text_input("Mobilnummer",         placeholder="+41 79 123 45 67")
        privat_nr  = st.text_input("Private Nummer",      placeholder="+41 44 123 45 67")
        geschaeft_nr = st.text_input("Geschäftsnummer",   placeholder="+41 44 987 65 43")
    with col_mail:
        st.markdown("**E-Mail**")
        privat_email  = st.text_input("Private E-Mail",   placeholder="max@gmail.com")
        geschaeft_email = st.text_input("Geschäfts-E-Mail", placeholder="m.muster@firma.ch")

    st.divider()

    # ── BLOCK 5: Digital / Firma ───────────────────────────────────────────
    st.markdown("#### 💻 Digital & Firma")
    col_dig1, col_dig2, col_dig3 = st.columns(3)
    with col_dig1:
        username   = st.text_input("Username / Handle",   placeholder="@maxmuster")
        domain     = st.text_input("Domain / Website",    placeholder="example.com")
    with col_dig2:
        firma      = st.text_input("Firma / Organisation",placeholder="Muster AG")
        ip         = st.text_input("IP-Adresse",          placeholder="1.2.3.4")
    with col_dig3:
        uid_nr     = st.text_input("UID-Nummer (CH)",     placeholder="CHE-123.456.789")
        ahv_nr     = st.text_input("AHV-Nummer (CH)",     placeholder="756.1234.5678.97")

    st.divider()

    # ── BLOCK 6: Fotos hochladen ───────────────────────────────────────────
    st.markdown("#### 📷 Fotos der Zielperson")
    st.caption("Fotos werden für Reverse Image Search verwendet und im Rapport abgebildet.")
    col_foto1, col_foto2 = st.columns([1,1])
    with col_foto1:
        foto_person = st.file_uploader(
            "Hauptfoto Zielperson",
            type=["jpg","jpeg","png","webp"],
            key="foto_person",
            help="Wird für Google Reverse Image, TinEye und PimEyes verwendet"
        )
        if foto_person:
            st.image(foto_person, caption="Zielperson", width=180)
    with col_foto2:
        fotos_weitere = st.file_uploader(
            "Weitere Fotos (mehrere möglich)",
            type=["jpg","jpeg","png","webp"],
            accept_multiple_files=True,
            key="fotos_weitere",
            help="Zusätzliche Fotos — werden im Rapport als Anhang aufgeführt"
        )
        if fotos_weitere:
            cols = st.columns(min(len(fotos_weitere), 4))
            for i, f in enumerate(fotos_weitere[:4]):
                cols[i].image(f, width=80)
            if len(fotos_weitere) > 4:
                st.caption(f"+ {len(fotos_weitere)-4} weitere Fotos")

    st.divider()

    # ── BLOCK 7: Familienangehörige ────────────────────────────────────────
    st.markdown("#### 👨‍👩‍👧‍👦 Familienangehörige")
    st.caption("Partner, Geschwister, Eltern, Grosseltern — werden separat im Rapport aufgeführt.")
    anzahl_famile = st.selectbox("Anzahl Familienangehörige", ["0","1","2","3","4","5","6+"])
    familie = []
    if anzahl_famile != "0":
        n_fam = min(int(anzahl_famile.replace("+","6")), 6)
        for i in range(n_fam):
            with st.expander(f"Familienangehöriger {i+1}", expanded=(i==0)):
                fc1, fc2, fc3, fc4 = st.columns(4)
                with fc1:
                    f_vorname  = st.text_input("Vorname",     key=f"fv_{i}", placeholder="Anna")
                    f_nachname = st.text_input("Nachname",    key=f"fn_{i}", placeholder="Muster")
                with fc2:
                    f_beziehung= st.selectbox("Beziehung",   key=f"fb_{i}",
                        options=["Partner/in","Ehemann","Ehefrau","Sohn","Tochter",
                                 "Vater","Mutter","Bruder","Schwester","Grossvater",
                                 "Grossmutter","Andere"])
                    f_geb      = st.text_input("Geburtsjahr",key=f"fg_{i}", placeholder="1980")
                with fc3:
                    f_geschl   = st.selectbox("Geschlecht",  key=f"fgs_{i}",
                        options=["(n/a)","männlich ♂","weiblich ♀"])
                    f_tel      = st.text_input("Telefon",    key=f"ft_{i}", placeholder="+41 79...")
                with fc4:
                    f_email    = st.text_input("E-Mail",     key=f"fe_{i}", placeholder="anna@...")
                    f_foto     = st.file_uploader("Foto",    key=f"ff_{i}",
                        type=["jpg","jpeg","png"], help="Optional")
                    if f_foto:
                        st.image(f_foto, width=60)

                if f_vorname or f_nachname:
                    familie.append({
                        "vorname":    f_vorname,
                        "nachname":   f_nachname,
                        "beziehung":  f_beziehung,
                        "geburtsjahr":f_geb,
                        "geschlecht": f_geschl.replace("(n/a)",""),
                        "telefon":    f_tel,
                        "email":      f_email,
                        "hat_foto":   f_foto is not None,
                    })

    st.divider()

    # ── BLOCK 8: Standort-Analyse ──────────────────────────────────────────
    st.markdown("#### 📍 Standort & Privatsphäre-Analyse")
    st.caption("Das Tool prüft ob Standortdaten öffentlich sichtbar sind und bewertet die Sicherheit der Privatadresse.")

    col_std1, col_std2 = st.columns(2)
    with col_std1:
        standort_check = st.checkbox("Standortdaten prüfen", value=True,
            help="Sucht nach öffentlichen GPS-Daten, Check-ins, Foto-Metadaten")
        geo_plattformen = st.multiselect("Plattformen für Standort-Check",
            ["Instagram","Facebook","Twitter/X","TikTok","Google Maps","Foursquare","Snapchat Map"],
            default=["Instagram","Facebook","Twitter/X"])
    with col_std2:
        privatsphere_check = st.checkbox("Privatsphäre-Bewertung", value=True,
            help="Bewertet ob Privatadresse durch öffentliche Daten gefährdet ist")
        sofortmassnahmen = st.checkbox("Sofortmassnahmen-Empfehlung", value=True,
            help="Gibt konkrete Empfehlungen falls Gefährdung erkannt wird")

    # ── BLOCK 9: Bildung & Ausbildung ─────────────────────────────────────────
    st.markdown("#### 🎓 Bildung, Ausbildung & Weiterbildung")
    st.caption(
        "DACH-Bildungsstufen (CH/DE/AT). "
        "Zertifikate hochladen → Plausibilitätsprüfung + Verlinkung offizielle Register."
    )

    # DACH-Bildungsstufen (Stand 2026, aktuell gehalten)
    BILDUNG_STUFEN_DACH = {
        "Schweiz 🇨🇭": [
            "(nicht angegeben)",
            "── Obligatorische Schule ──",
            "Primarstufe (1.–6. Klasse)",
            "Sekundarstufe I – Realschule / Sekundarschule (7.–9. Klasse)",
            "Sekundarstufe I – Progymnasium / Untergymnasium (7.–9. Klasse)",
            "── Sekundarstufe II ──",
            "Berufliche Grundbildung EBA (2-jährig, eidg. Berufsattest)",
            "Berufliche Grundbildung EFZ (3–4-jährig, eidg. Fähigkeitszeugnis)",
            "Berufsmaturität (BMS, Typ I oder II)",
            "Fachmittelschule (FMS) / Fachmaturität",
            "Gymnasiale Maturität (Gymnasium)",
            "── Tertiär B – Höhere Berufsbildung ──",
            "Höhere Fachschule (HF, Diploma HF)",
            "Berufsprüfung (BP, eidg. Fachausweis)",
            "Höhere Fachprüfung (HFP, eidg. Diplom)",
            "── Tertiär A – Hochschulen ──",
            "Fachhochschule (FH) – Bachelor",
            "Fachhochschule (FH) – Master",
            "Pädagogische Hochschule (PH) – Bachelor",
            "Pädagogische Hochschule (PH) – Master",
            "Universität / ETH – Bachelor",
            "Universität / ETH – Master",
            "Universität / ETH – Doktorat (Dr. / PhD)",
            "── Weiterbildung ──",
            "CAS (Certificate of Advanced Studies)",
            "DAS (Diploma of Advanced Studies)",
            "MAS (Master of Advanced Studies) / MBA",
            "Andere Weiterbildung / Kurs",
        ],
        "Deutschland 🇩🇪": [
            "(nicht angegeben)",
            "── Grundschule ──",
            "Grundschule (1.–4. Klasse)",
            "── Sekundarstufe I ──",
            "Hauptschulabschluss (9. Klasse)",
            "Mittlerer Schulabschluss / Realschulabschluss (10. Klasse)",
            "Erweiterter Hauptschulabschluss",
            "── Sekundarstufe II ──",
            "Fachhochschulreife (schulisch, 12. Klasse)",
            "Allgemeine Hochschulreife / Abitur (12./13. Klasse)",
            "Berufsausbildung (Dual, IHK- oder HWK-Abschluss)",
            "Berufsausbildung (schulisch, Berufsfachschule)",
            "── Aufstiegsfortbildung ──",
            "Techniker / Betriebswirt / Fachwirt (Fachschule, DQR-6)",
            "Meister (Handwerk / Industrie, DQR-6)",
            "── Hochschule ──",
            "Bachelor (FH / HAW)",
            "Bachelor (Universität)",
            "Bachelor (Duale Hochschule, DHBW)",
            "Master (FH / HAW)",
            "Master (Universität)",
            "Diplom FH (auslaufend)",
            "Diplom Uni (auslaufend)",
            "Staatsexamen (Lehramt, Medizin, Jura, Pharmazie)",
            "Promotion (Dr. / Dr.-Ing. / Dr. rer. nat. etc.)",
            "Habilitation",
            "── Weiterbildung ──",
            "Zertifikatslehrgang (IHK / HWK / Träger)",
            "MBA / Executive Education",
            "Andere Weiterbildung / Kurs",
        ],
        "Österreich 🇦🇹": [
            "(nicht angegeben)",
            "── Pflichtschule ──",
            "Volksschule (1.–4. Klasse)",
            "Mittelschule / NMS (5.–8./9. Klasse)",
            "AHS Unterstufe (5.–8. Klasse)",
            "Polytechnische Schule (9. Klasse)",
            "── Sekundarstufe II ──",
            "Lehrabschluss (Berufsschule dual, Lehrberuf)",
            "Berufsbildende mittlere Schule (BMS, 3–4-jährig)",
            "AHS Matura (Gymnasium / Realgymnasium)",
            "BHS Matura – HTL (Höhere Technische Lehranstalt)",
            "BHS Matura – HAK (Handelsakademie)",
            "BHS Matura – HLW / HUM / HBLA",
            "Reife- und Diplomprüfung (BHS, 5-jährig)",
            "── Post-Sekundar / Tertiär ──",
            "Kolleg (2-jährig, nach Matura)",
            "Werkmeisterschule / Meisterprüfung",
            "Aufbaulehrgang",
            "── Hochschule ──",
            "Fachhochschule (FH) – Bachelor",
            "Fachhochschule (FH) – Master",
            "Pädagogische Hochschule (PH) – Bachelor / Master",
            "Universität – Bachelor",
            "Universität – Master / Diplom",
            "Privatuniversität – Bachelor / Master",
            "Doktorat / PhD",
            "── Weiterbildung ──",
            "Lehrgang universitären Charakters",
            "MBA / Executive Education",
            "Andere Weiterbildung / Kurs",
        ],
    }

    anzahl_bildung = st.selectbox("Anzahl Bildungseinträge", ["0","1","2","3","4","5"])
    bildung_eintraege = []

    if anzahl_bildung != "0":
        n_bil = int(anzahl_bildung)
        for i in range(n_bil):
            with st.expander(f"Bildungseintrag {i+1}", expanded=(i == 0)):
                bc1, bc2 = st.columns(2)
                with bc1:
                    b_land = st.selectbox(
                        "Land der Ausbildung",
                        ["Schweiz 🇨🇭", "Deutschland 🇩🇪", "Österreich 🇦🇹", "Andere"],
                        key=f"b_land_{i}"
                    )
                    stufen = BILDUNG_STUFEN_DACH.get(b_land, ["(nicht angegeben)", "Anderer Abschluss"])
                    b_stufe = st.selectbox(
                        "Bildungsstufe / Abschlusstyp",
                        [s for s in stufen if not s.startswith("──")],
                        key=f"b_stufe_{i}"
                    )
                    b_institution = st.text_input(
                        "Institution (Name der Schule / Hochschule / Betrieb)",
                        placeholder="z. B. ETH Zürich / IHK München / BBRZ Wien",
                        key=f"b_inst_{i}"
                    )
                with bc2:
                    b_abschluss = st.text_input(
                        "Abschluss / Titel / Zertifikat",
                        placeholder="z. B. Bachelor of Science Informatik / EFZ Koch",
                        key=f"b_abs_{i}"
                    )
                    col_j1, col_j2 = st.columns(2)
                    with col_j1:
                        b_von = st.text_input("Von (Jahr)", placeholder="2018", key=f"b_von_{i}")
                    with col_j2:
                        b_bis = st.text_input("Bis (Jahr)", placeholder="2021", key=f"b_bis_{i}")
                    b_verif = st.checkbox(
                        "Abschluss-Verifikation anfordern",
                        value=True,
                        key=f"b_verif_{i}",
                        help="Generiert Links zu offiziellen Registern und prüft Plausibilität"
                    )

                b_zert = st.file_uploader(
                    "Zertifikat / Diplom hochladen (optional, für Plausibilitätsprüfung)",
                    type=["jpg","jpeg","png","pdf"],
                    key=f"b_zert_{i}",
                    help="Wird lokal analysiert (Aussteller, Datum, Stempel, Formatcheck)"
                )
                if b_zert:
                    st.success(f"✅ Dokument hochgeladen: {b_zert.name} ({b_zert.size // 1024} KB)")

                if b_institution or b_abschluss or b_stufe != "(nicht angegeben)":
                    bildung_eintraege.append({
                        "land":        b_land.replace(" 🇨🇭","").replace(" 🇩🇪","").replace(" 🇦🇹",""),
                        "stufe":       b_stufe,
                        "institution": b_institution,
                        "abschluss":   b_abschluss,
                        "von":         b_von,
                        "bis":         b_bis,
                        "verifikation":b_verif,
                        "hat_zertifikat": b_zert is not None,
                        "zertifikat_name": b_zert.name if b_zert else "",
                    })

    st.divider()

    # Alle Kontaktdaten zusammenfassen fuer das Target-Objekt
    email   = privat_email or geschaeft_email
    telefon = mobil_nr or privat_nr or geschaeft_nr
    priv_adresse_tmp = " ".join(filter(None,[priv_strasse, priv_plz, priv_ort]))

    # Validierung
    has_input = any([vorname, nachname, email, username, domain, ip, firma,
                     mobil_nr, privat_email, geschaeft_email])
    if not has_input:
        st.info("Bitte mindestens einen Datenpunkt eingeben.")

    start_btn = st.button("🔍 Recherche starten",
                          type="primary",
                          disabled=not has_input,
                          use_container_width=True)

with tab_info:
    st.markdown("""
### Verwendung

1. **Zieldaten eingeben** — mindestens Name, E-Mail, Domain oder Username
2. **Einstellungen** in der linken Sidebar anpassen
3. **Recherche starten** — das Tool fuehrt automatisch durch alle Module
4. **Rapport herunterladen** — PDF fuer Kunden, JSON fuer Weiterverarbeitung

### Module

| Modul | Was wird abgefragt |
|-------|-------------------|
| WHOIS | Registrar, Datum, Nameserver, Registrant |
| DNS | A-Record, Reverse DNS |
| IPInfo | ASN, Standort, Zeitzone |
| HaveIBeenPwned | E-Mail in Datenlecks |
| Social Links | Such-Links fuer 15+ Plattformen |
| CH-Register | Zefix, Moneyhouse, UID, Betreibung |
| Reverse Image | Google Images, TinEye, PimEyes |
| Dark Web S1 | IntelligenceX, LeakIX, Dehashed-Links |
| Dark Web S2 | Ahmia.fi (mit/ohne Tor) |

### Dark-Web-Recherche

**Schicht 1** laeuft ohne Tor — durchsucht oeffentliche Leak-Datenbanken
die auch Dark-Web-Quellen indexieren.

**Schicht 2** benoetigt Tor (Port 9050). Tor installieren:
- macOS: `brew install tor && tor`
- Linux: `sudo apt install tor && sudo service tor start`
- Windows: Tor Browser starten (enthaelt Tor-Dienst)

### Fuer oeffentliches Hosting (Streamlit Cloud)

```bash
# 1. requirements.txt erstellen:
echo "streamlit requests python-whois reportlab colorama beautifulsoup4" > requirements.txt

# 2. GitHub-Repo erstellen und beide Dateien pushen:
#    - osint_app.py
#    - osint_core.py

# 3. streamlit.io/cloud -> New App -> GitHub-Repo auswaehlen -> Deploy
```

Der Link ist dann oeffentlich zugaenglich fuer jeden Nutzer.
    """)

# ── Recherche ausführen ───────────────────────────────────────────────────────
if start_btn and has_input:
    t = Target()
    t.vorname    = vorname
    t.nachname   = nachname
    t.email      = privat_email or geschaeft_email
    t.telefon    = mobil_nr or privat_nr or geschaeft_nr
    t.username   = username
    t.domain     = domain
    t.ip         = ip
    t.firma      = firma
    t.zivilstand = zivilstand if zivilstand != "(nicht angegeben)" else ""
    t.kunde      = kunde
    t.vertraulich= vertraulich
    t.sprache    = sprache

    def clean_flag(s):
        return s.replace("(nicht angegeben)","").replace(" 🇨🇭","").replace(" 🇩🇪","").replace(" 🇦🇹","").strip()

    priv_adresse_full = " ".join(filter(None,[priv_strasse, priv_plz, priv_ort, clean_flag(priv_land)]))
    biz_adresse_full  = " ".join(filter(None,[biz_strasse,  biz_plz,  biz_ort,  clean_flag(biz_land)]))
    t.ort = priv_adresse_full or biz_adresse_full or ""

    # Zusatzinfos
    extra_lines = []
    if geburtsdatum:                          extra_lines.append(f"Geburtsdatum: {geburtsdatum}")
    if geschlecht != "(nicht angegeben)":     extra_lines.append(f"Geschlecht: {geschlecht}")
    if nationalitaet != "(nicht angegeben)":  extra_lines.append(f"Nationalitaet: {clean_flag(nationalitaet)}")
    if land != "(nicht angegeben)":           extra_lines.append(f"Wohnsitzland: {clean_flag(land)}")
    if beruf:                                 extra_lines.append(f"Beruf: {beruf}")
    if priv_adresse_full:                     extra_lines.append(f"Privatadresse: {priv_adresse_full}")
    if biz_adresse_full:                      extra_lines.append(f"Geschaeftsadresse: {biz_adresse_full}")
    if mobil_nr:                              extra_lines.append(f"Mobil: {mobil_nr}")
    if privat_nr:                             extra_lines.append(f"Privat Tel: {privat_nr}")
    if geschaeft_nr:                          extra_lines.append(f"Geschaeft Tel: {geschaeft_nr}")
    if privat_email:                          extra_lines.append(f"Private E-Mail: {privat_email}")
    if geschaeft_email:                       extra_lines.append(f"Geschaeft E-Mail: {geschaeft_email}")
    if uid_nr:                                extra_lines.append(f"UID: {uid_nr}")
    t.uid_nr = uid_nr
    import json as _json
    t.bildung_json = _json.dumps(bildung_eintraege, ensure_ascii=False)
    if ahv_nr:                                extra_lines.append(f"AHV: {ahv_nr}")
    for i,b in enumerate(bildung_eintraege):
        zert_flag = " [Zertifikat vorhanden]" if b["hat_zertifikat"] else " [kein Zertifikat]"
        verif_flag = " [Verifikation angefordert]" if b["verifikation"] else ""
        extra_lines.append(
            f"Bildung {i+1}: {b['stufe']} | {b['institution']} | "
            f"{b['abschluss']} | {b['von']}–{b['bis']} | {b['land']}"
            f"{zert_flag}{verif_flag}"
        )
    for i,k in enumerate(kinder):
        extra_lines.append(f"Kind {i+1}: {k['name']} {k['geburtsjahr']} {k['geschlecht']}".strip())
    if sprache_ziel:                          extra_lines.append(f"Sprachen: {', '.join(sprache_ziel)}")
    for i,f in enumerate(familie):
        extra_lines.append(f"Familie {i+1}: {f['beziehung']} {f['vorname']} {f['nachname']} {f['geburtsjahr']}".strip())

    with st.sidebar:
        if extra_lines:
            st.markdown("### 📋 Erfasste Daten")
            for line in extra_lines:
                st.caption(f"✓ {line}")

    subject = t.fullname or privat_email or domain or ip or username
    st.divider()
    st.markdown(f"## 📊 Ergebnisse: {subject}")

    progress = st.progress(0)
    status   = st.empty()

    with tempfile.TemporaryDirectory() as tmpdir:
        from osint_core import (run_whois, run_dns, run_ipinfo, run_hibp,
                                 run_social_links, run_ch_register,
                                 run_image_reverse, run_aggregators,
                                 run_darkweb_leaks, run_darkweb_tor,
                                 run_bildung_check,
                                 run_phone_link_analysis,
                                 run_standort_karte,
                                 run_empfehlungen,
                                 run_bedingungen_check,
                                 _GEAENDERTE_BEDINGUNGEN,
                                 save_json, save_pdf)
        try:
            from osint_social import run_social_media_posts
            has_social = True
        except ImportError:
            has_social = False
        import time, base64

        all_findings = []
        steps = [
            (run_whois,        "WHOIS-Abfrage ...",            8),
            (run_dns,          "DNS-Lookup ...",               15),
            (run_ipinfo,       "IP-Informationen ...",         22),
            (run_hibp,         "HaveIBeenPwned-Check ...",     30),
            (run_social_links, "Social-Media-Links ...",       38),
            (run_ch_register,  "Schweizer Register ...",       45),
            (run_image_reverse,"Reverse Image ...",            52),
            (run_aggregators,  "OSINT-Aggregatoren ...",       54),
            (run_bildung_check,        "🎓 Bildungs-Verifikation ...",   62),
            (run_phone_link_analysis,  "📞 Telefon Link-Analyse ...",    66),
            (run_standort_karte,       "🗺️ Standort-Karte ...",          70),
        ]
        if has_social:
            steps.append((run_social_media_posts, "📱 Social Media Posts ...", 76))
        if darkweb_aktiv:
            steps += [
                (run_darkweb_leaks, "🌑 Dark-Web-Leaks ...", 87),
                (run_darkweb_tor,   "🌑 Tor-Suche ...",       95),
            ]

        social_done = False
        for fn, msg, pct in steps:
            status.markdown(f"⏳ {msg}")
            progress.progress(pct)
            if has_social and fn == run_social_media_posts:
                if not social_done:
                    all_findings += fn(t)
                    social_done = True
            else:
                all_findings += fn(t)
            time.sleep(0.2)

        # ── Bedingungen-Check + Empfehlungen ─────────────────────────────
        status.markdown("⏳ ⚡ Geänderte Bedingungen prüfen ...")
        all_findings += run_bedingungen_check(t, all_findings)
        time.sleep(0.1)
        status.markdown("⏳ 💡 Empfehlungen generieren ...")
        all_findings += run_empfehlungen(t, all_findings)
        time.sleep(0.1)

        progress.progress(100)
        status.empty()

        # ── Foto-Analyse ──────────────────────────────────────────────────
        foto_findings = []
        alle_fotos = []
        if foto_person:
            alle_fotos.append(("Hauptfoto Zielperson", foto_person))
        for i, f in enumerate(fotos_weitere or []):
            alle_fotos.append((f"Weiteres Foto {i+1}", f))
        for i, fam in enumerate(familie):
            if fam.get("hat_foto"):
                alle_fotos.append((f"Foto {fam['beziehung']} {fam['vorname']}", None))

        if alle_fotos:
            nq = quote(t.fullname) if t.fullname else quote(subject)
            for foto_name, foto_obj in alle_fotos:
                foto_findings.append(Finding(
                    "Fotos & Videos", "Reverse Image Search",
                    foto_name,
                    f"Foto hochgeladen — Reverse Image Search ausfuehren",
                    url=f"https://images.google.com/searchbyimage?image_url={nq}"
                ))
                foto_findings.append(Finding(
                    "Fotos & Videos", "TinEye Reverse",
                    foto_name,
                    "Foto auf TinEye hochladen fuer exakte Bild-Treffer",
                    url="https://tineye.com/"
                ))
                foto_findings.append(Finding(
                    "Fotos & Videos", "PimEyes Gesichtserkennung",
                    foto_name,
                    "Gesichtsbasierte Suche — findet gleiche Person auf anderen Seiten",
                    url="https://pimeyes.com/"
                ))
            all_findings += foto_findings

        # ── Video-Suche ───────────────────────────────────────────────────
        if t.fullname or username:
            nq = quote(t.fullname or username)
            video_findings = [
                Finding("Fotos & Videos", "YouTube Suche",
                        t.fullname or username,
                        "Videos ueber oder von der Person",
                        url=f"https://www.youtube.com/results?search_query={nq}"),
                Finding("Fotos & Videos", "Google Videos",
                        t.fullname or username,
                        "Video-Suche Google",
                        url=f"https://www.google.com/search?q={nq}&tbm=vid"),
                Finding("Fotos & Videos", "Vimeo Suche",
                        t.fullname or username,
                        "Vimeo Video-Suche",
                        url=f"https://vimeo.com/search?q={nq}"),
            ]
            all_findings += video_findings

        # ── Standort & Privatsphäre-Analyse ──────────────────────────────
        standort_findings = []
        if standort_check:
            nq = quote(t.fullname or subject)
            for plat in (geo_plattformen or []):
                urls = {
                    "Instagram":   f"https://instahunt.huntintel.io/?q={nq}",
                    "Twitter/X":   f"https://birdhunt.huntintel.io/?q={nq}",
                    "Facebook":    f"https://www.facebook.com/search/posts?q={nq}",
                    "TikTok":      f"https://www.tiktok.com/search?q={nq}",
                    "Google Maps": f"https://www.google.com/maps/search/{nq}",
                    "Foursquare":  f"https://foursquare.com/explore?q={nq}",
                    "Snapchat Map":"https://map.snapchat.com",
                }
                if plat in urls:
                    standort_findings.append(Finding(
                        "Standort-Analyse", f"{plat} Standort-Check",
                        t.fullname or subject,
                        f"Pruefen ob Standortdaten auf {plat} oeffentlich sichtbar sind",
                        url=urls[plat]
                    ))
            all_findings += standort_findings

        # ── Privatsphäre-Bewertung ────────────────────────────────────────
        privatsphere_findings = []
        privatsphere_score = 0   # 0=sicher, 1=eingeschraenkt, 2=gefaehrdet, 3=sofort handeln
        privatsphere_punkte = []

        if privatsphere_check:
            # Bewertungskriterien
            if alle_fotos:
                privatsphere_score = max(privatsphere_score, 1)
                privatsphere_punkte.append("Fotos der Person online — Gesichtserkennung moeglich")
            if priv_adresse_full and len(alle_fotos) > 0:
                privatsphere_score = max(privatsphere_score, 2)
                privatsphere_punkte.append("Privatadresse UND Fotos vorhanden — Identifizierung moeglich")
            if kinder and alle_fotos:
                privatsphere_score = max(privatsphere_score, 2)
                privatsphere_punkte.append("Kinder + Fotos — erhoehte Schutzbeduerftigkeit")
            if len(geo_plattformen or []) >= 3:
                privatsphere_score = max(privatsphere_score, 1)
                privatsphere_punkte.append("Standortdaten auf mehreren Plattformen moeglich")
            if priv_adresse_full and any(f.typ=="Datenleck" for f in all_findings):
                privatsphere_score = max(privatsphere_score, 3)
                privatsphere_punkte.append("KRITISCH: Privatadresse + Datenleck gefunden")
            if alle_fotos and any(f.modul=="Dark Web Leaks" for f in all_findings):
                privatsphere_score = max(privatsphere_score, 2)
                privatsphere_punkte.append("Fotos + Dark-Web-Treffer — Profil moeglicherweise kompromittiert")

            # Sofortmassnahmen je nach Score
            massnahmen = []
            if privatsphere_score >= 3:
                massnahmen = [
                    "Alle Passwörter sofort ändern (E-Mail zuerst)",
                    "2-Faktor-Authentifizierung auf allen Konten aktivieren",
                    "Polizei informieren falls Bedrohung vorliegt",
                    "Social-Media-Profile auf 'Privat' setzen",
                    "Google Alert für eigenen Namen einrichten",
                    "Fotos von öffentlichen Profilen entfernen",
                    "Adresse aus öffentlichen Verzeichnissen löschen (local.ch, tel.search.ch)",
                ]
            elif privatsphere_score == 2:
                massnahmen = [
                    "Social-Media-Profile auf 'Privat' setzen",
                    "Standort-Freigabe in Apps deaktivieren",
                    "Fotos auf EXIF-Daten prüfen (Standort entfernen)",
                    "Google Alert für eigenen Namen einrichten",
                    "Passwörter ändern + 2FA aktivieren",
                ]
            elif privatsphere_score == 1:
                massnahmen = [
                    "Privatsphäre-Einstellungen auf Social Media prüfen",
                    "Standort-Freigabe überprüfen",
                    "EXIF-Daten aus Fotos entfernen vor dem Teilen",
                ]

            # Findings für Privatsphäre
            score_labels = {0:"✅ SICHER", 1:"🟡 EINGESCHRAENKT", 2:"🔴 GEFAEHRDET", 3:"🚨 SOFORT HANDELN"}
            score_details = {
                0: "Keine kritischen Privatsphäre-Risiken erkannt.",
                1: "Einige Privatsphäre-Risiken vorhanden — Massnahmen empfohlen.",
                2: "Erhebliche Risiken — Privatadresse/Privatsphäre moeglicherweise gefaehrdet.",
                3: "KRITISCH — Sofortmassnahmen erforderlich. Privatadresse kompromittiert."
            }
            privatsphere_findings.append(Finding(
                "Privatsphäre-Bewertung",
                score_labels[privatsphere_score],
                score_details[privatsphere_score],
                " | ".join(privatsphere_punkte) if privatsphere_punkte else "Keine kritischen Punkte",
            ))
            for i, m in enumerate(massnahmen):
                privatsphere_findings.append(Finding(
                    "Privatsphäre-Bewertung",
                    f"Massnahme {i+1}",
                    m,
                    "Empfohlene Sofortmassnahme"
                ))
            all_findings += privatsphere_findings

        # Dateien speichern
        ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        safe = subject.replace(" ","_").replace("@","_")
        pdf_path  = os.path.join(tmpdir, f"osint_{safe}_{ts}.pdf")
        json_path = os.path.join(tmpdir, f"osint_{safe}_{ts}.json")
        save_json(t, all_findings, json_path)
        save_pdf(t, all_findings, pdf_path)

        # Token verbrauchen (nach erfolgreichem Rapport)
        if TOKEN_SYSTEM_AKTIV and st.session_state.get("token_wert"):
            use_token(
                st.session_state.token_wert,
                ziel_name=t.fullname or subject,
                rapport_datei=os.path.basename(pdf_path)
            )
            info = st.session_state.token_info
            rest = info.get("rapporte_rest", 1) - 1
            st.session_state.token_info["rapporte_rest"] = rest
            if rest <= 0:
                # Token aufgebraucht → beim nächsten Mal neuer Token nötig
                st.session_state.token_validiert = False
                st.session_state.token_wert = ""

        # ── Statistiken ──
        dw_count   = sum(1 for f in all_findings if f.darkweb)
        leak_count = sum(1 for f in all_findings if f.modul=="HaveIBeenPwned" and f.typ=="Datenleck")
        dw_hits    = sum(1 for f in all_findings if f.darkweb and "Fund" in f.typ)
        foto_count = len(alle_fotos)

        c1,c2,c3,c4,c5 = st.columns(5)
        c1.markdown(f'<div class="stat-box"><div class="number">{len(all_findings)}</div><div class="label">Findings total</div></div>', unsafe_allow_html=True)
        c2.markdown(f'<div class="stat-box"><div class="number">{leak_count}</div><div class="label">Datenlecks</div></div>', unsafe_allow_html=True)
        c3.markdown(f'<div class="stat-box dw"><div class="number">{dw_count}</div><div class="label">Dark Web</div></div>', unsafe_allow_html=True)
        c4.markdown(f'<div class="stat-box"><div class="number">{foto_count}</div><div class="label">Fotos hochgeladen</div></div>', unsafe_allow_html=True)
        c5.markdown(f'<div class="stat-box"><div class="number">{len(familie)}</div><div class="label">Familienangehörige</div></div>', unsafe_allow_html=True)

        st.markdown("")

        # ── Privatsphäre-Banner ───────────────────────────────────────────
        if privatsphere_check:
            if privatsphere_score == 3:
                st.markdown(f"""<div class="risk-high">
                    🚨 <b>PRIVATSPHÄRE: SOFORT HANDELN</b> —
                    Privatadresse und/oder persönliche Daten kompromittiert.
                    {len([f for f in privatsphere_findings if 'Massnahme' in f.typ])} Sofortmassnahmen unten aufgeführt.
                </div>""", unsafe_allow_html=True)
            elif privatsphere_score == 2:
                st.markdown('<div class="risk-high">🔴 <b>PRIVATSPHÄRE: GEFÄHRDET</b> — Erhebliche Risiken erkannt. Massnahmen empfohlen.</div>', unsafe_allow_html=True)
            elif privatsphere_score == 1:
                st.markdown('<div class="risk-medium">🟡 <b>PRIVATSPHÄRE: EINGESCHRÄNKT</b> — Einige Risiken vorhanden.</div>', unsafe_allow_html=True)
            else:
                st.markdown('<div class="risk-low">✅ <b>PRIVATSPHÄRE: SICHER</b> — Keine kritischen Risiken erkannt.</div>', unsafe_allow_html=True)

        st.markdown("")

        # ── Risikoeinschätzung ────────────────────────────────────────────
        if leak_count > 2 or dw_hits > 3:
            st.markdown(f'<div class="risk-high">🔴 <b>DATENSICHERHEIT: HOCH</b> — {leak_count} Datenleck(s), {dw_hits} Dark-Web-Treffer.</div>', unsafe_allow_html=True)
        elif leak_count > 0 or dw_hits > 0:
            st.markdown(f'<div class="risk-medium">🟡 <b>DATENSICHERHEIT: MITTEL</b> — {leak_count} Datenleck(s), {dw_hits} Dark-Web-Treffer.</div>', unsafe_allow_html=True)
        else:
            st.markdown('<div class="risk-low">🟢 <b>DATENSICHERHEIT: NIEDRIG</b> — Keine kritischen Funde.</div>', unsafe_allow_html=True)

        st.markdown("")

        # ── Downloads ─────────────────────────────────────────────────────
        col_dl1, col_dl2 = st.columns(2)
        with open(pdf_path, "rb") as f:
            col_dl1.download_button("📄 PDF-Rapport herunterladen", data=f.read(),
                file_name=f"osint_{safe}_{ts}.pdf", mime="application/pdf",
                use_container_width=True, type="primary")
        with open(json_path, "rb") as f:
            col_dl2.download_button("📦 JSON-Daten herunterladen", data=f.read(),
                file_name=f"osint_{safe}_{ts}.json", mime="application/json",
                use_container_width=True)

        st.divider()

        # ── Fotos anzeigen ────────────────────────────────────────────────
        if alle_fotos:
            st.markdown("#### 📷 Hochgeladene Fotos")
            foto_cols = st.columns(min(len(alle_fotos), 5))
            for i, (fname, fobj) in enumerate(alle_fotos[:5]):
                if fobj:
                    foto_cols[i].image(fobj, caption=fname, use_container_width=True)
            st.markdown("")

        # ── Familienangehörige anzeigen ───────────────────────────────────
        if familie:
            st.markdown("#### 👨‍👩‍👧‍👦 Familienangehörige")
            for fam in familie:
                st.markdown(
                    f'<div class="finding-card">'
                    f'<b>{fam["beziehung"]}</b>: {fam["vorname"]} {fam["nachname"]} '
                    f'{"| Geb. " + fam["geburtsjahr"] if fam["geburtsjahr"] else ""} '
                    f'{"| " + fam["geschlecht"] if fam["geschlecht"] else ""} '
                    f'{"| 📞 " + fam["telefon"] if fam["telefon"] else ""} '
                    f'{"| ✉ " + fam["email"] if fam["email"] else ""}'
                    f'{"| 📷 Foto vorhanden" if fam["hat_foto"] else ""}'
                    f'</div>',
                    unsafe_allow_html=True
                )
            st.markdown("")

        # ── Findings Tabs ─────────────────────────────────────────────────
        by_mod = {}
        for f in all_findings: by_mod.setdefault(f.modul,[]).append(f)

        SOCIAL_MODS = {"Twitter/X Posts","Reddit Posts","TikTok Posts","Instagram Posts",
                       "Telegram Posts","Facebook Posts","LinkedIn Posts","WeChat Posts","LINE Posts"}
        DARK_MODS   = {"Dark Web Leaks","Dark Web Tor"}
        FOTO_MODS   = {"Fotos & Videos","Standort-Analyse","Privatsphäre-Bewertung"}
        REG_MODS    = {"Zefix CH","UID-Register CH","Moneyhouse","Betreibungsregister CH","Grundbuch CH","Handelsregister DE","Firmenbuch AT","OpenCorporates"}
        BILD_MODS   = {"Bildung & Ausbildung CH","Bildung & Ausbildung DE","Bildung & Ausbildung AT","Bildung & Ausbildung","Bildungs-Verifikation"}
        PHONE_MODS  = {"📞 Telefon Link-Analyse"}
        KARTE_MODS  = {"🗺️ Standort-Karte"}
        EMPF_MODS   = {"💡 Empfehlungen"}
        BED_MODS    = {"⚡ Geänderte Bedingungen"}

        social_findings = {m:v for m,v in by_mod.items() if m in SOCIAL_MODS}
        dark_findings   = {m:v for m,v in by_mod.items() if m in DARK_MODS}
        foto_mod_f      = {m:v for m,v in by_mod.items() if m in FOTO_MODS}
        reg_findings    = {m:v for m,v in by_mod.items() if m in REG_MODS}
        bild_findings   = {m:v for m,v in by_mod.items() if m in BILD_MODS}
        phone_findings  = {m:v for m,v in by_mod.items() if m in PHONE_MODS}
        karte_findings  = {m:v for m,v in by_mod.items() if m in KARTE_MODS}
        empf_findings   = {m:v for m,v in by_mod.items() if m in EMPF_MODS}
        bed_findings    = {m:v for m,v in by_mod.items() if m in BED_MODS}
        other_findings  = {m:v for m,v in by_mod.items()
                           if m not in SOCIAL_MODS|DARK_MODS|FOTO_MODS|REG_MODS|BILD_MODS|PHONE_MODS|KARTE_MODS|EMPF_MODS|BED_MODS}

        reg_count   = sum(len(v) for v in reg_findings.values())
        bild_count  = sum(len(v) for v in bild_findings.values())
        phone_count = sum(len(v) for v in phone_findings.values())
        karte_count = sum(len(v) for v in karte_findings.values())
        empf_count  = sum(len(v) for v in empf_findings.values())
        bed_count   = sum(len(v) for v in bed_findings.values())

        # Bedingungen: Anzahl kritischer Dienste für Tab-Label
        bed_kritisch = sum(
            1 for bc in _GEAENDERTE_BEDINGUNGEN
            if "❌" in bc.get("sicher_gesamt","") or "⚠️" in bc.get("status","")
        )
        bed_label = f"⚡ Bedingungen ({bed_count})" + (f" ⚠️{bed_kritisch}" if bed_kritisch else "")

        # Empfehlungen: Anzahl dringender Punkte für Tab-Label
        empf_dringend = sum(
            1 for items in empf_findings.values()
            for f in items if "DRINGEND" in f.typ or "🔴" in f.typ
        )
        empf_label = (f"💡 Empfehlungen ({empf_count})"
                      if not empf_dringend
                      else f"💡 Empfehlungen ({empf_count}) 🚨{empf_dringend}")

        (res_tab1, res_tab2, res_tab3, res_tab4, res_tab5,
         res_tab6, res_tab7, res_tab8, res_tab9, res_tab10) = st.tabs([
            f"🔎 OSINT ({sum(len(v) for v in other_findings.values())})",
            f"📱 Social Media ({sum(len(v) for v in social_findings.values())})",
            f"🏛 Register ({reg_count})",
            f"🎓 Bildung ({bild_count})",
            f"📞 Telefon ({phone_count})",
            f"🗺️ Karte ({karte_count})",
            f"📷 Fotos & Standort ({sum(len(v) for v in foto_mod_f.values())})",
            f"🌑 Dark Web ({sum(len(v) for v in dark_findings.values())})",
            bed_label,
            empf_label,
        ])

        def render_findings_bild(bild_dict):
            """Spezialisierte Anzeige für Bildungs-Findings mit Ampel-Status."""
            if not bild_dict:
                st.info("Keine Bildungseinträge erfasst oder Verifikation nicht angefordert.")
                return
            for modul, items in bild_dict.items():
                with st.expander(f"🎓 {modul} ({len(items)})", expanded=True):
                    for item in items:
                        if item.typ in ("✅ Verifizierbar","⚠️ Eingeschränkt verifizierbar",
                                        "❌ Nicht automatisch verifizierbar","ℹ️ Hinweis"):
                            color_map = {
                                "✅ Verifizierbar":            "#F0FFF4",
                                "⚠️ Eingeschränkt verifizierbar": "#FFF8E8",
                                "❌ Nicht automatisch verifizierbar": "#FFF0F0",
                                "ℹ️ Hinweis":                  "#F0F4FF",
                            }
                            bg = color_map.get(item.typ, "#F8FAFF")
                            url_html = (f'<br><a href="{item.url}" target="_blank" '
                                        f'style="font-size:0.8em;color:#0050C8">'
                                        f'🔗 {item.url[:80]}</a>') if item.url else ""
                            det_html  = (f'<br><span style="font-size:0.8em;color:#555">'
                                         f'{item.details}</span>') if item.details else ""
                            st.markdown(
                                f'<div style="background:{bg};border:1px solid #ccc;'
                                f'border-radius:6px;padding:0.7rem 1rem;margin:0.3rem 0;">'
                                f'<b>{item.typ}</b>: {item.wert}{det_html}{url_html}</div>',
                                unsafe_allow_html=True
                            )
                        else:
                            url_html = (f'<br><a href="{item.url}" target="_blank" '
                                        f'style="font-size:0.8em;color:#0050C8">'
                                        f'🔗 {item.url[:80]}</a>') if item.url else ""
                            det_html  = (f'<br><span style="font-size:0.8em;color:#64748B">'
                                         f'{item.details[:200]}</span>') if item.details else ""
                            st.markdown(
                                f'<div class="finding-card">'
                                f'<b>{item.typ}</b>: {item.wert}{det_html}{url_html}</div>',
                                unsafe_allow_html=True
                            )

        def render_findings(mods_dict, expanded_mods=None):
            if not mods_dict:
                st.info("Keine Daten in dieser Kategorie.")
                return
            if expanded_mods is None: expanded_mods = set()
            for modul, items in mods_dict.items():
                is_dw = any(i.darkweb for i in items)
                icon  = "🌑" if is_dw else ("📱" if modul in SOCIAL_MODS else
                        ("📷" if modul in FOTO_MODS else "🔎"))
                with st.expander(f"{icon} {modul} ({len(items)})",
                                 expanded=(modul in expanded_mods)):
                    for item in items:
                        card_cls = "finding-card darkweb" if item.darkweb else "finding-card"
                        dw_m     = '<span class="dw-badge">★ DARK WEB</span>' if item.darkweb else ""
                        url_html = (f'<br><a href="{item.url}" target="_blank" '
                                    f'style="font-size:0.8em;color:#0050C8">'
                                    f'🔗 {item.url[:75]}</a>') if item.url else ""
                        det_html = (f'<br><span style="font-size:0.8em;color:#64748B">'
                                    f'{item.details[:180]}</span>') if item.details else ""
                        st.markdown(
                            f'<div class="{card_cls}">'
                            f'<b>{item.typ}</b>{dw_m}: {item.wert}{det_html}{url_html}'
                            f'</div>', unsafe_allow_html=True)

        with res_tab1:
            render_findings(other_findings, expanded_mods={"HaveIBeenPwned"})
        with res_tab2:
            if social_findings:
                real_posts = [f for items in social_findings.values()
                              for f in items if f.typ not in ["Profil-Link","Such-Link","Kanal-Link","Profil"]]
                st.markdown(f"**{len(real_posts)} echte Posts** gefunden.")
                render_findings(social_findings, expanded_mods=set(social_findings.keys()))
            else:
                st.info("Username eingeben für Post-Suche.")
        with res_tab3:
            if reg_findings:
                reg_real = sum(1 for items in reg_findings.values()
                               for f in items if f.typ not in ["Such-Link","Detailabfrage",
                               "Kanton ZH","Kanton BE","Alle Kantone"])
                st.markdown(f"**{reg_real} direkte Registereintraege** aus {len(reg_findings)} Registern.")
                st.markdown("")
                render_findings(reg_findings, expanded_mods={"Zefix CH","OpenCorporates"})
            else:
                st.info("Firma oder Name eingeben fuer Register-Abfragen (Zefix, Handelsregister, Firmenbuch).")
        with res_tab4:
            if bild_findings:
                nicht_verifizierbar = sum(
                    1 for items in bild_findings.values()
                    for f in items if "Nicht automatisch" in f.typ
                )
                verifizierbar = sum(
                    1 for items in bild_findings.values()
                    for f in items if "Verifizierbar" in f.typ and "Nicht" not in f.typ
                )
                if nicht_verifizierbar:
                    st.warning(
                        f"⚠️ **{nicht_verifizierbar} Eintrag/Einträge konnten nicht automatisch "
                        f"verifiziert werden** — im Rapport explizit ausgewiesen."
                    )
                if verifizierbar:
                    st.success(f"✅ {verifizierbar} Einträge über offizielle Register verifizierbar.")
                render_findings_bild(bild_findings)
            else:
                st.info("Bildungseinträge erfassen und 'Abschluss-Verifikation anfordern' aktivieren.")

        with res_tab5:
            # ── 📞 Telefon Link-Analyse ──────────────────────────────────
            if phone_findings:
                items_flat = [f for v in phone_findings.values() for f in v]
                aktiv = [f for f in items_flat if f.typ.startswith("✅")]
                hinweis = [f for f in items_flat if f.typ.startswith("ℹ️")]
                manual  = [f for f in items_flat if f.typ.startswith("⚠️") or f.typ.startswith("❓")]

                col_a, col_b, col_c = st.columns(3)
                with col_a:
                    st.metric("🟢 Aktive Treffer", len(aktiv))
                with col_b:
                    st.metric("ℹ️ Manuelle Prüfung", len(hinweis))
                with col_c:
                    st.metric("⚠️ Unklar / Fehler", len(manual))

                st.caption(
                    "**Methodik (analog MAX Intelligence):** Telefonnummer wird gegen öffentliche "
                    "Endpunkte und Lookup-Seiten aller grossen Plattformen geprüft. "
                    "Einträge mit ℹ️ erfordern manuelle Verifikation via App."
                )
                st.markdown("---")
                for modul, items in phone_findings.items():
                    with st.expander(f"📞 {modul} ({len(items)} Checks)", expanded=True):
                        for item in items:
                            if item.typ.startswith("✅"):
                                bg, border = "#F0FFF4", "#68D391"
                            elif item.typ.startswith("❓") or item.typ.startswith("⚠️"):
                                bg, border = "#FFF8E8", "#F6C252"
                            elif item.typ.startswith("ℹ️"):
                                bg, border = "#EFF6FF", "#90C4F9"
                            elif item.typ.startswith("🔍"):
                                bg, border = "#F3F4FF", "#A0A8F8"
                            elif item.typ.startswith("🛠"):
                                bg, border = "#FAF0FF", "#C084FC"
                            else:
                                bg, border = "#F8FAFF", "#D0E0FF"
                            url_html = (f'<br><a href="{item.url}" target="_blank" '
                                        f'style="font-size:0.8em;color:#0050C8">'
                                        f'🔗 Öffnen: {item.url[:80]}</a>') if item.url else ""
                            det_html = (f'<br><span style="font-size:0.8em;color:#555">'
                                        f'{item.details}</span>') if item.details else ""
                            st.markdown(
                                f'<div style="background:{bg};border:1px solid {border};'
                                f'border-left:4px solid {border};border-radius:6px;'
                                f'padding:0.6rem 1rem;margin:0.25rem 0;">'
                                f'<b>{item.typ}</b>: {item.wert}{det_html}{url_html}</div>',
                                unsafe_allow_html=True
                            )
            else:
                st.info("Telefonnummer eingeben um die Telefon Link-Analyse zu starten.")

        with res_tab6:
            # ── 🗺️ Standort-Karte ────────────────────────────────────────
            if karte_findings:
                api_key_gesetzt = bool(os.environ.get("GOOGLE_MAPS_API_KEY",""))
                if not api_key_gesetzt:
                    st.info(
                        "💡 **Tipp:** Setze die Umgebungsvariable `GOOGLE_MAPS_API_KEY` um "
                        "Satelliten- und Street-View-Bilder direkt in den Rapport einzubetten "
                        "(wie MAX Intelligence). Ohne Key: nur klickbare Links."
                    )
                for modul, items in karte_findings.items():
                    with st.expander(f"🗺️ {modul} ({len(items)} Einträge)", expanded=True):
                        for item in items:
                            # Bild-Findings im UI anzeigen
                            if item.details and item.details.startswith(("__BILD_SAT__","__BILD_SV__")):
                                img_path = item.details.split("__", 2)[-1]
                                if os.path.exists(img_path):
                                    label = "🛰️ Satellitenbild" if "__BILD_SAT__" in item.details else "📷 Street View"
                                    st.markdown(f"**{label}:** {item.wert}")
                                    st.image(img_path, use_container_width=True)
                                continue
                            if item.typ.startswith("ℹ️"):
                                bg, border = "#EFF6FF", "#90C4F9"
                            else:
                                bg, border = "#F8FAFF", "#D0E0FF"
                            url_html = (f'<br><a href="{item.url}" target="_blank" '
                                        f'style="font-size:0.8em;color:#0050C8">'
                                        f'🔗 {item.url[:80]}</a>') if item.url else ""
                            det_html = (f'<br><span style="font-size:0.8em;color:#555">'
                                        f'{item.details}</span>') if item.details and not item.details.startswith("__") else ""
                            st.markdown(
                                f'<div style="background:{bg};border:1px solid {border};'
                                f'border-left:4px solid {border};border-radius:6px;'
                                f'padding:0.6rem 1rem;margin:0.25rem 0;">'
                                f'<b>{item.typ}</b>: {item.wert}{det_html}{url_html}</div>',
                                unsafe_allow_html=True
                            )
            else:
                st.info("Wohnort oder Firma eingeben um die Standort-Karte zu aktivieren.")

        with res_tab7:
            render_findings(foto_mod_f, expanded_mods={"Privatsphäre-Bewertung","Fotos & Videos"})
        with res_tab8:
            if dark_findings:
                render_findings(dark_findings, expanded_mods=DARK_MODS)
            else:
                st.info("Dark-Web-Recherche deaktiviert oder keine Ergebnisse.")

        with res_tab9:
            # ── ⚡ Geänderte Bedingungen ──────────────────────────────────────
            st.markdown("### ⚡ Geänderte Bedingungen — Datenschutz & Sicherheit")
            st.markdown(
                '<div style="background:#FFF3CD;border:1px solid #FFC107;border-radius:6px;'
                'padding:0.7rem 1rem;margin:0.5rem 0;font-size:0.85em;">'
                '⚠️ <b>Wichtiger Hinweis:</b> Die rechtlichen und technischen Bedingungen der hier '
                'aufgeführten Dienste können sich jederzeit ändern. Diese Übersicht basiert auf '
                'verifizierten Quellen (Stand April 2026) und wird fortlaufend aktualisiert. '
                'Bei kritischen Änderungen sind mehrere unabhängige Quellen angegeben.</div>',
                unsafe_allow_html=True
            )

            # Zusammenfassung oben
            n_sicher   = sum(1 for d in _GEAENDERTE_BEDINGUNGEN if d.get("sicher_gesamt","") == "✅ Ja")
            n_bedingt  = sum(1 for d in _GEAENDERTE_BEDINGUNGEN if "⚠️" in d.get("sicher_gesamt",""))
            n_kritisch = sum(1 for d in _GEAENDERTE_BEDINGUNGEN if "❌" in d.get("sicher_gesamt",""))

            col1, col2, col3 = st.columns(3)
            with col1: st.metric("✅ Sicher", n_sicher)
            with col2: st.metric("⚠️ Bedingt sicher", n_bedingt)
            with col3: st.metric("❌ Kritisch / Nicht sicher", n_kritisch)
            st.markdown("---")

            for dienst_info in _GEAENDERTE_BEDINGUNGEN:
                dienst  = dienst_info.get("dienst","")
                logo    = dienst_info.get("logo","🔧")
                status  = dienst_info.get("status","")
                s_inh   = dienst_info.get("sicher_inhalt", None)
                s_meta  = dienst_info.get("sicher_meta",   None)
                s_ges   = dienst_info.get("sicher_gesamt", "")
                was     = dienst_info.get("was_geaendert","")
                datum   = dienst_info.get("datum","")
                datsich = dienst_info.get("datensicherheit_gesamt","")
                empf    = dienst_info.get("empfehlung","")
                quellen = dienst_info.get("quellen",[])

                # Farbe nach Gesamtstatus
                if "❌" in s_ges:
                    bg, border = "#FFF0F0", "#E53E3E"
                    exp_open = True
                elif "⚠️" in s_ges:
                    bg, border = "#FFFBEE", "#D4A017"
                    exp_open = True
                else:
                    bg, border = "#F0FFF4", "#68D391"
                    exp_open = False

                with st.expander(f"{logo} {dienst}  —  {s_ges}", expanded=exp_open):
                    # Status-Banner
                    st.markdown(
                        f'<div style="background:{bg};border:1px solid {border};'
                        f'border-left:5px solid {border};border-radius:6px;'
                        f'padding:0.6rem 1rem;margin:0.3rem 0;">'
                        f'<b>Status:</b> {status}'
                        + (f'&nbsp;&nbsp;<span style="color:#606060;font-size:0.85em">({datum})</span>' if datum else "")
                        + '</div>',
                        unsafe_allow_html=True
                    )

                    # Inhalt vs. Metadaten Indikatoren
                    inh_icon  = "✅" if s_inh  else ("❌" if s_inh is False else "❓")
                    meta_icon = "✅" if s_meta else ("❌" if s_meta is False else "❓")
                    st.markdown(
                        f'<div style="display:flex;gap:1.5rem;margin:0.4rem 0;">'
                        f'<span><b>Inhalt E2E:</b> {inh_icon}</span>'
                        f'<span><b>Metadaten:</b> {meta_icon}</span>'
                        f'<span><b>Gesamt:</b> {s_ges}</span>'
                        f'</div>',
                        unsafe_allow_html=True
                    )

                    if was:
                        st.markdown("**Was hat sich geändert?**")
                        st.markdown(
                            f'<div style="background:#F7FAFC;border:1px solid #CBD5E0;'
                            f'border-radius:4px;padding:0.5rem 0.8rem;font-size:0.88em;">'
                            f'{was}</div>',
                            unsafe_allow_html=True
                        )

                    if datsich:
                        st.markdown("**Datensicherheit (Gesamtbewertung):**")
                        st.markdown(
                            f'<div style="background:#EBF8FF;border:1px solid #90CDF4;'
                            f'border-radius:4px;padding:0.5rem 0.8rem;font-size:0.88em;">'
                            f'{datsich}</div>',
                            unsafe_allow_html=True
                        )

                    if empf:
                        st.markdown("**Empfehlung:**")
                        st.markdown(
                            f'<div style="background:#F0FFF4;border:1px solid #9AE6B4;'
                            f'border-radius:4px;padding:0.5rem 0.8rem;font-size:0.88em;">'
                            f'💡 {empf}</div>',
                            unsafe_allow_html=True
                        )

                    if quellen:
                        st.markdown("**Quellen (mehrfach verifiziert):**")
                        for q in quellen:
                            q_titel = q.get("titel","")
                            q_url   = q.get("url","")
                            if q_url:
                                st.markdown(
                                    f'<a href="{q_url}" target="_blank" '
                                    f'style="display:block;font-size:0.82em;color:#0050C8;margin:2px 0;">'
                                    f'🔗 {q_titel}</a>',
                                    unsafe_allow_html=True
                                )
                            else:
                                st.markdown(
                                    f'<span style="font-size:0.82em;color:#606060">📄 {q_titel}</span>',
                                    unsafe_allow_html=True
                                )

        with res_tab10:
            # ── 💡 Empfehlungen ──────────────────────────────────────────────
            if empf_findings:
                items_all = [f for v in empf_findings.values() for f in v]
                hoch   = [f for f in items_all if "🔴" in f.typ or "DRINGEND" in f.typ]
                mittel = [f for f in items_all if "🟡" in f.typ]
                gruen  = [f for f in items_all if "🟢" in f.typ]
                info   = [f for f in items_all if "ℹ️" in f.typ]

                # Metriken
                col1,col2,col3,col4 = st.columns(4)
                with col1: st.metric("🔴 Dringend",   len(hoch))
                with col2: st.metric("🟡 Wichtig",    len(mittel))
                with col3: st.metric("🟢 Empfohlen",  len(gruen))
                with col4: st.metric("ℹ️ Information", len(info))

                # Quellenhinweis
                st.markdown(
                    '<div style="background:#EFF6FF;border:1px solid #90C4F9;border-radius:6px;'
                    'padding:0.7rem 1rem;margin:0.5rem 0;font-size:0.85em;">'
                    '📚 <b>Quellen dieser Empfehlungen:</b> J. Braun «Digital Awareness Today» (2019/2023) · '
                    'heise.de · Chaos Computer Club (CCC) · Wired · BSI · NCSC Schweiz · EFF<br>'
                    '✅ = Verifiziert &nbsp;|&nbsp; ⚠️ = Plausibel (Einschränkung beachten) &nbsp;|&nbsp; '
                    '❓ = Unsicher (explizit ausgewiesen)</div>',
                    unsafe_allow_html=True
                )
                st.markdown("---")

                # Dringende Empfehlungen zuerst
                if hoch:
                    st.error(f"🚨 **{len(hoch)} dringende Massnahmen** — sofortige Handlung empfohlen")

                # Nach Kategorie gruppieren
                cats = {}
                for item in items_all:
                    cats.setdefault(item.typ, []).append(item)

                # Dringend zuerst, dann nach Priorität
                prio_order = ["🔴","🟡","🟢","ℹ️"]
                cats_sorted = sorted(cats.items(),
                    key=lambda x: next((i for i,p in enumerate(prio_order) if p in x[0]), 99))

                for cat_typ, cat_items in cats_sorted:
                    if "🔴" in cat_typ or "DRINGEND" in cat_typ:
                        bg, border, icon = "#FFF0F0","#E53E3E","🔴"
                    elif "🟡" in cat_typ:
                        bg, border, icon = "#FFFBEE","#D4A017","🟡"
                    elif "🟢" in cat_typ:
                        bg, border, icon = "#F0FFF4","#68D391","🟢"
                    else:
                        bg, border, icon = "#EFF6FF","#90C4F9","ℹ️"

                    with st.expander(f"{cat_typ} ({len(cat_items)})",
                                     expanded=("🔴" in cat_typ or "DRINGEND" in cat_typ)):
                        for item in cat_items:
                            # Zuverlässigkeits-Badge
                            rel_badge = ""
                            if item.details:
                                if "✅ Verifiziert" in item.details:
                                    rel_badge = '<span style="background:#C6F6D5;color:#1A6A1A;padding:1px 6px;border-radius:8px;font-size:0.75em;margin-left:6px">✅ Verifiziert</span>'
                                elif "⚠️ Plausibel" in item.details:
                                    rel_badge = '<span style="background:#FEFCBF;color:#744210;padding:1px 6px;border-radius:8px;font-size:0.75em;margin-left:6px">⚠️ Plausibel</span>'
                                elif "❓" in item.details:
                                    rel_badge = '<span style="background:#FED7D7;color:#742A2A;padding:1px 6px;border-radius:8px;font-size:0.75em;margin-left:6px">❓ Unsicher</span>'

                            url_html = (f'<br><a href="{item.url}" target="_blank" '
                                        f'style="font-size:0.8em;color:#0050C8">'
                                        f'🔗 Quelle öffnen</a>') if item.url else ""
                            src_html = (f'<br><span style="font-size:0.75em;color:#606060">'
                                        f'{item.details[:200]}</span>') if item.details else ""

                            st.markdown(
                                f'<div style="background:{bg};border:1px solid {border};'
                                f'border-left:4px solid {border};border-radius:6px;'
                                f'padding:0.7rem 1rem;margin:0.3rem 0;">'
                                f'{rel_badge}'
                                f'<p style="margin:0.3rem 0 0;">{item.wert}</p>'
                                f'{src_html}{url_html}</div>',
                                unsafe_allow_html=True
                            )
            else:
                st.info("Empfehlungen werden nach Abschluss der Analyse generiert.")
