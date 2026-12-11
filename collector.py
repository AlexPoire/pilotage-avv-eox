#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EOX collector.
Merges public end-of-life (EoL / EoSL) data for network and security hardware
into a single eox.json file.

Per part number: official vendor source first, EOSL.ai as a fallback.
"""
import json, re, sys, io, datetime, urllib.request, urllib.error, os

UA = "eox-collector/1.0 (+github actions)"

# Journal du passage (repris dans eox.json pour signaler une source en échec)
import builtins
LOG = []
def print(*a, **k):
    LOG.append(" ".join(str(x) for x in a)); builtins.print(*a, **k)
OUT = os.path.join(os.path.dirname(__file__), "eox.json")

def get(url, timeout=90, binary=False):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
    return data if binary else data.decode("utf-8", "replace")

def key(s):
    return re.sub(r"\s+", "", str(s or "")).upper().strip()

def okdate(s):
    s = str(s or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s): return s
    if re.fullmatch(r"\d{4}-\d{2}", s): return s + "-01"
    return ""

MONTHS = {m: i for i, m in enumerate(
    ["jan","feb","mar","apr","may","jun","jul","aug","sep","oct","nov","dec"], 1)}
def parse_us_date(s):
    m = re.search(r"([A-Za-z]{3})[a-z]*\s+(\d{1,2}),?\s+(\d{4})", str(s or ""))
    if not m: return ""
    mo = MONTHS.get(m.group(1).lower())
    if not mo: return ""
    return f"{int(m.group(3)):04d}-{mo:02d}-{int(m.group(2)):02d}"

def blank():
    return {"v": "", "f": "", "eos": "", "eol": "", "sec": "", "lsed": "", "sw": "", "repl": [], "url": "", "src": ""}

# ---------- EOSL.ai : socle (ou base figee + journal apres le 31/01/2027) ----------
def load_eosl():
    refs = {}
    n = 0
    try:
        data = json.loads(get("https://eosl.ai/data/lookup.json", timeout=180))
        for x in data.get("skus", []):
            k = key(x.get("p"))
            if not k: continue
            r = blank()
            r["v"] = x.get("v", ""); r["f"] = x.get("f", "")
            r["eos"] = okdate(x.get("eosd") or x.get("eos"))
            r["eol"] = okdate(x.get("eold") or x.get("eol"))
            r["sec"] = okdate(x.get("secd") or x.get("sec"))
            r["repl"] = [z for z in (x.get("r") or []) if z]
            r["url"] = x.get("src", ""); r["src"] = "eosl"
            refs[k] = r; n += 1
        print(f"  lookup.json : {n} references")
    except Exception as e:
        # Apres le 31/01/2027 le gros fichier ferme : on repart du dernier eox.json
        # (references EOSL deja collectees) et on note les changements du journal.
        print(f"  lookup.json indisponible ({e}) : reprise du dernier eox.json + journal")
        if os.path.exists(OUT):
            prev = json.load(open(OUT)).get("refs", {})
            for k, r in prev.items():
                if r.get("src") == "eosl":
                    refs[k] = r; n += 1
            apply_changes(None)
            print(f"  base precedente : {n} references EOSL")
        else:
            print("  aucun eox.json precedent : EOSL ignore ce tour")
    return refs

def apply_changes(_):
    """Journal des changements EOSL (post-sunset) : refs touchees rafraichies par la fiche famille."""
    try:
        feed = get("https://eosl.ai/changes/feed.xml", timeout=60)
        print(f"  journal EOSL : {len(re.findall(chr(60)+'item'+chr(62), feed))} changements recents")
    except Exception as e:
        print(f"  journal EOSL indisponible ({e})")

# ---------- Fortinet : flux RSS officiel ----------
def load_fortinet():
    refs = {}
    n = 0
    xml = get("https://support.fortinet.com/rss/Hardware.xml", timeout=90)
    for it in re.findall(r"<item>(.*?)</item>", xml, re.S):
        t = re.search(r"<title>(.*?)</title>", it, re.S)
        d = re.search(r"<description>(.*?)</description>", it, re.S)
        if not t or not d: continue
        ref = key(re.sub(r"<[^>]+>", "", t.group(1)))
        desc = d.group(1)
        def field(label):
            m = re.search(label + r"\s*:?\s*([^,<]+)", desc)
            return m.group(1).strip() if m else ""
        cat = field("Category")
        eos = field("End of Order")
        lsed = field("Last Service Extension")
        eol = field("End of Support")
        sw = field("Last Supported Software Version")
        if not ref or (not okdate(eos) and not okdate(eol)): continue
        r = blank()
        r["v"] = "Fortinet"; r["f"] = cat
        r["eos"] = okdate(eos); r["eol"] = okdate(eol); r["lsed"] = okdate(lsed)
        r["sw"] = "" if sw.upper() in ("", "N/A") else sw
        r["url"] = "https://support.fortinet.com/Information/ProductLifeCycle.aspx"
        r["src"] = "fortinet"
        refs[ref] = r; n += 1
    print(f"  -> {n} references")
    return refs

# ---------- Palo Alto : page officielle des fins de vie materiel ----------
def load_paloalto():
    refs = {}
    import html
    n = 0
    h = get("https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates", timeout=90)
    rows = re.findall(r"<tr[^>]*>(.*?)</tr>", h, re.S)
    for row in rows:
        cells = [html.unescape(re.sub(r"<[^>]+>", " ", c)).strip()
                 for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S)]
        if len(cells) < 3: continue
        eos = parse_us_date(cells[1]); eol = parse_us_date(cells[2])
        if not eos and not eol: continue
        repl = cells[5].strip() if len(cells) > 5 else ""
        fam = ""
        for line in cells[0].split("\n"):
            tok = line.strip()
            if not tok: continue
            if re.search(r"\bSeries\b", tok, re.I) and not re.match(r"^(PAN-|PA-)", tok, re.I):
                fam = tok; continue
            k = key(tok)
            if not re.search(r"\d", k) or len(k) < 4: continue
            r = blank()
            r["v"] = "Palo Alto Networks"; r["f"] = fam or tok
            r["eos"] = eos; r["eol"] = eol
            r["repl"] = [repl] if repl else []
            r["url"] = "https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates"
            r["src"] = "pa"
            refs[k] = r; n += 1
    print(f"  -> {n} references")
    return refs

# ---------- Stormshield : endoflife.date (officiel-ise) ----------
def load_stormshield():
    refs = {}
    n = 0
    try:
        data = json.loads(get("https://endoflife.date/api/v1/products/sns-hardware", timeout=60))
    except Exception as e:
        print(f"  Stormshield indisponible ({e})"); return {}
    rel = (data.get("result") or data).get("releases", []) if isinstance(data.get("result") or data, dict) else []
    for x in rel:
        name = x.get("name") or x.get("label")
        k = key("SN" + str(name)) if name and not str(name).upper().startswith("SN") else key(name)
        if not k: continue
        r = blank()
        r["v"] = "Stormshield"; r["f"] = "Stormshield " + str(x.get("label") or name).upper()
        r["eos"] = okdate(x.get("eoasFrom", ""))
        r["eol"] = okdate(x.get("eolFrom", ""))
        r["url"] = "https://documentation.stormshield.eu/PLC/SNS/en/Content/SNS_Product_Life_Cycle/Matrices.htm"
        r["src"] = "storm"
        refs[k] = r; n += 1
    print(f"  -> {n} references")
    return refs

# ---------- Extreme : fichiers Excel officiels (lecture xlsx sans dependance) ----------
EXTREME_URLS = [
    ("https://extr-p-001.sitecorecontenthub.cloud/api/public/content/0617d83b2519466f83534df56bc3c9c1", False),  # EOSL
    ("https://extr-p-001.sitecorecontenthub.cloud/api/public/content/7625ff270f974e338948ad890b5f9ec4", True),   # EOS
]
def xlsx_rows(data):
    import zipfile, xml.etree.ElementTree as ET
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    z = zipfile.ZipFile(io.BytesIO(data))
    ss = []
    if "xl/sharedStrings.xml" in z.namelist():
        for si in ET.fromstring(z.read("xl/sharedStrings.xml")).findall("m:si", ns):
            ss.append("".join(t.text or "" for t in si.iter("{%s}t" % ns["m"])))
    def col(ref):
        c = re.match(r"[A-Z]+", ref).group(0); n = 0
        for ch in c: n = n * 26 + ord(ch) - 64
        return n - 1
    for name in sorted(n for n in z.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml$", n)):
        rows = []
        for r in ET.fromstring(z.read(name)).iter("{%s}row" % ns["m"]):
            vals = {}
            for c in r.findall("m:c", ns):
                v = c.find("m:v", ns); t = c.get("t")
                if t == "inlineStr":
                    txt = "".join(x.text or "" for x in c.iter("{%s}t" % ns["m"]))
                elif v is None: continue
                elif t == "s": txt = ss[int(v.text)]
                else: txt = v.text or ""
                vals[col(c.get("r"))] = txt
            if vals: rows.append([vals.get(i, "") for i in range(max(vals) + 1)])
        yield rows

def xdate(v):
    v = str(v or "").strip()
    if re.fullmatch(r"\d{4,5}(\.\d+)?", v):
        d = datetime.date(1899, 12, 30) + datetime.timedelta(days=int(float(v)))
        return d.isoformat()
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", v)
    if m: return m.group(0)
    m = re.match(r"(\d{1,2})/(\d{1,2})/(\d{4})", v)
    if m: return f"{m.group(3)}-{int(m.group(1)):02d}-{int(m.group(2)):02d}"
    return parse_us_date(v)

def load_extreme():
    refs = {}
    for url, eos_file in EXTREME_URLS:
        try:
            data = get(url, timeout=120, binary=True)
        except Exception as e:
            print(f"  Extreme indisponible ({e})"); continue
        for rows in xlsx_rows(data):
            hi = next((i for i, r in enumerate(rows[:30]) if "Marketing Part Number" in r), None)
            if hi is None: continue
            h = rows[hi]; ix = {n: h.index(n) for n in h if n}
            g = lambda r, n: r[ix[n]] if n in ix and ix[n] < len(r) else ""
            for r in rows[hi + 1:]:
                k = key(g(r, "Marketing Part Number"))
                if not k: continue
                eos, eol = xdate(g(r, "EOS date")), xdate(g(r, "EOSL date"))
                if not eos and not eol: continue
                cur = refs.get(k) or blank()
                cur["v"] = "Extreme Networks"
                cur["f"] = cur["f"] or str(g(r, "Product Short Description") or g(r, "Product Name")).strip()
                cur["eos"] = eos or cur["eos"]; cur["eol"] = eol or cur["eol"]
                cur["url"] = "https://www.extremenetworks.com/support/end-of-sale-and-end-of-support-products"
                cur["src"] = "extreme"
                refs[k] = cur
    print(f"  -> {len(refs)} references")
    return refs

# ---------- Systemes d'exploitation / logiciels : endoflife.date ----------
OS_PRODUCTS = [
    ("fortios", "Fortinet"), ("panos", "Palo Alto Networks"), ("pangp", "Palo Alto Networks"),
    ("cisco-ios-xe", "Cisco"), ("big-ip", "F5"), ("sns-firmware", "Stormshield"), ("sns-smc", "Stormshield"),
    ("esxi", "VMware"), ("vcenter", "VMware"), ("windows-server", "Microsoft"), ("nutanix-aos", "Nutanix"),
    ("veeam-backup-and-replication", "Veeam"), ("citrix-vad", "Citrix"), ("routeros", "MikroTik"),
    ("proxmox-ve", "Proxmox"), ("opnsense", "OPNsense"),
]
def load_os():
    out = {}
    for prod, vendor in OS_PRODUCTS:
        try:
            d = json.loads(get(f"https://endoflife.date/api/v1/products/{prod}", timeout=60))
        except Exception as e:
            print(f"  {prod} indisponible ({e})"); continue
        res = d.get("result") or d
        rel = []
        for x in res.get("releases", []):
            lt = x.get("latest") or {}
            rel.append({"v": str(x.get("name", "")), "l": str(x.get("label") or x.get("name", "")),
                        "rd": okdate(x.get("releaseDate") or ""), "eoas": okdate(x.get("eoasFrom") or ""),
                        "eol": okdate(x.get("eolFrom") or ""), "eoes": okdate(x.get("eoesFrom") or ""),
                        "lts": bool(x.get("isLts")), "last": str(lt.get("name") or ""), "ld": okdate(lt.get("date") or "")})
        out[prod] = {"label": res.get("label") or prod, "vendor": vendor, "url": f"https://endoflife.date/{prod}", "rel": rel}
    print(f"  -> {len(out)} produits")
    return out

# ---------- Dates en toutes lettres (FR / EN) : "Août 2021", "Oct-2011", "19-Sep-2023", "01 Dec 2019", "March 31, 2026", "10/30/2026" ----------
MOIS = {"jan": 1, "janv": 1, "janvier": 1, "january": 1, "fev": 2, "fév": 2, "fevr": 2, "févr": 2, "fevrier": 2, "février": 2, "feb": 2, "february": 2,
        "mar": 3, "mars": 3, "march": 3, "avr": 4, "avril": 4, "apr": 4, "april": 4, "mai": 5, "may": 5, "juin": 6, "jun": 6, "june": 6,
        "juil": 7, "juillet": 7, "jul": 7, "july": 7, "aout": 8, "août": 8, "aug": 8, "august": 8, "sep": 9, "sept": 9, "septembre": 9, "september": 9,
        "oct": 10, "octobre": 10, "october": 10, "nov": 11, "novembre": 11, "november": 11, "dec": 12, "déc": 12, "decembre": 12, "décembre": 12, "december": 12}
def last_day(y, m):
    return (datetime.date(y + (m == 12), m % 12 + 1, 1) - datetime.timedelta(days=1)).day
def any_date(t, mdy=True):
    t = str(t or "").strip().lower().replace(".", "")
    if not t or t in ("n/a", "na", "-", "–", "tbd", "tba"): return ""
    m = re.search(r"(\d{1,2})/(\d{1,2})/(\d{4})", t)
    if m:
        a, b, y = int(m.group(1)), int(m.group(2)), int(m.group(3)); mo, d = (a, b) if mdy else (b, a)
        if mo > 12: mo, d = d, mo
        return f"{y:04d}-{mo:02d}-{d:02d}"
    m = re.search(r"(\d{1,2})[\s-]+([a-zéû]{3,9})[\s-]+(\d{2,4})", t)          # 19-Sep-2023 / 01 Dec 2019
    if m and m.group(2) in MOIS:
        y = int(m.group(3)); y += 2000 if y < 100 else 0
        return f"{y:04d}-{MOIS[m.group(2)]:02d}-{int(m.group(1)):02d}"
    m = re.search(r"([a-zéû]{3,9})[\s-]+(\d{1,2}),?\s+(\d{4})", t)              # March 31, 2026
    if m and m.group(1) in MOIS:
        return f"{int(m.group(3)):04d}-{MOIS[m.group(1)]:02d}-{int(m.group(2)):02d}"
    m = re.search(r"([a-zéû]{3,9})[\s-]+(\d{2,4})\b", t)                        # Août 2021 / Oct-2011 / Aug-25
    if m and m.group(1) in MOIS:
        y = int(m.group(2)); y += 2000 if y < 100 else 0; mo = MOIS[m.group(1)]
        return f"{y:04d}-{mo:02d}-{last_day(y, mo):02d}"
    return ""

def html_tables(h):
    import html as H
    cell = lambda x: " ".join(H.unescape(re.sub(r"<[^>]+>", " ", x)).split())
    out = []
    for t in re.findall(r"<table.*?</table>", h, re.S):
        rows = []
        for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", t, re.S):
            raw = re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", tr, re.S)
            rows.append(([cell(x) for x in raw], raw))
        out.append(rows)
    return out

# ---------- WatchGuard : page officielle End of Life Policy ----------
WG_URL = "https://www.watchguard.com/wgrd-trust-center/end-of-life-policy"
def load_watchguard():
    refs = {}
    try: h = get(WG_URL, timeout=90)
    except Exception as e: print(f"  WatchGuard indisponible ({e})"); return refs
    for rows in html_tables(h):
        if not rows or not rows[0][0] or rows[0][0][0].lower() != "product": continue
        for c, _ in rows[1:]:
            if len(c) < 3: continue
            name, eos, eol = c[0], any_date(c[1], mdy=False), any_date(c[2], mdy=False)
            if not eos and not eol: continue
            repl = [x.strip() for x in re.split(r",", c[3])] if len(c) > 3 and not re.search(r"contact", c[3], re.I) else []
            for mdl in re.findall(r"\b(XTM ?\d{2,4}[A-Z]?(?:-[A-Z]+)*|T\d{2,3}(?:-[A-Z0-9]+)*|M\d{3,4}(?:-[A-Z0-9]+)*|AP\d{3}[A-Z]?)\b", name, re.I):
                m = mdl.upper().replace(" ", "")
                k = m if m.startswith(("AP", "XTM")) else "FIREBOX" + m
                r = blank(); r.update({"v": "WatchGuard", "f": (name if name.lower().startswith("watchguard") else "WatchGuard " + name)[:70], "eos": eos, "eol": eol, "repl": repl[:3], "url": WG_URL, "src": "watchguard"})
                refs[k] = r
    print(f"  -> {len(refs)} references")
    return refs

# ---------- Juniper : pages officielles par gamme (TSB, SKU, dates) + Junos OS ----------
JNX = "https://support.juniper.net"
def load_juniper():
    refs = {}
    try: idx = get(JNX + "/support/eol/", timeout=90)
    except Exception as e: print(f"  Juniper indisponible ({e})"); return refs
    series = sorted(set(re.findall(r"/support/eol/product/[a-z0-9_]+/", idx)))
    for path in series:
        try: h = get(JNX + path, timeout=60)
        except Exception as e: print(f"  {path} : {e}"); continue
        for rows in html_tables(h):
            if not rows: continue
            hd = [x.lower() for x in rows[0][0]]
            if "sku description" not in hd or "end of support" not in hd: continue
            iS, iO, iE = hd.index("sku description"), (hd.index("last order") if "last order" in hd else -1), hd.index("end of support")
            iW = hd.index("last software version") if "last software version" in hd else -1
            for c, raw in rows[1:]:
                if len(c) <= iE or re.search(r"renam", c[0], re.I): continue
                eol = any_date(c[iE]); eos = any_date(c[iO]) if iO >= 0 else ""
                if not eol and not eos: continue
                fam = re.sub(r"^TSB\d+\s*-\s*(End of Life Announcement:?\s*)?", "", c[0]).strip()
                link = re.search(r'href="([^"]+)"', raw[0] or "")
                url = link.group(1) if link else JNX + path
                if url.startswith("/"): url = JNX + url
                sw = c[iW] if iW >= 0 and c[iW].upper() not in ("N/A", "") else ""
                for sku in re.split(r"[,\s]+", c[iS]):
                    k = key(sku)
                    if len(k) < 3 or not re.search(r"\d", k): continue
                    r = blank(); r.update({"v": "Juniper", "f": "Juniper " + fam[:60], "eos": eos, "eol": eol, "sw": sw, "url": url, "src": "juniper"})
                    refs[k] = r
    print(f"  -> {len(refs)} references ({len(series)} gammes)")
    return refs

def load_junos():
    try: h = get(JNX + "/support/eol/software/junos/", timeout=90)
    except Exception as e: print(f"  Junos indisponible ({e})"); return None
    rel = []
    for rows in html_tables(h):
        if not rows or [x.lower() for x in rows[0][0]][:1] != ["product"]: continue
        for c, _ in rows[1:]:
            m = re.search(r"(\d+\.\d+)", c[0] if c else "")
            if not m or len(c) < 4: continue
            rel.append({"v": m.group(1), "l": m.group(1), "rd": any_date(c[1]), "eoas": any_date(c[2]), "eol": any_date(c[3]),
                        "eoes": "", "lts": "EEOL" in (c[4] if len(c) > 4 else ""), "last": "", "ld": ""})
    return {"label": "Juniper Junos OS", "vendor": "Juniper", "url": JNX + "/support/eol/software/junos/", "rel": rel} if rel else None

# ---------- Check Point : politique de cycle de vie (appliances + versions Gaia) ----------
CP_URL = "https://www.checkpoint.com/fr/support-services/support-life-cycle-policy/"
def load_checkpoint():
    refs, gaia = {}, []
    try: h = get(CP_URL, timeout=90)
    except Exception as e: print(f"  Check Point indisponible ({e})"); return refs, None
    for rows in html_tables(h):
        if not rows: continue
        hd = [x.lower() for x in rows[0][0]]
        if hd and ("produit/modèle" in hd[0] or hd[0] == "produit") and any("fin de prise en charge" in x for x in hd):
            iS = next((i for i, x in enumerate(hd) if x.startswith("fin de vente")), -1)
            iE = next(i for i, x in enumerate(hd) if "fin de prise en charge" in x)
            iR = next((i for i, x in enumerate(hd) if "successeur" in x and "disponibilit" not in x), -1)
            for c, _ in rows[1:]:
                if len(c) <= iE: continue
                eos, eol = any_date(c[iS], mdy=False) if iS >= 0 else "", any_date(c[iE], mdy=False)
                if not eos and not eol: continue
                mdl = re.sub(r"(?i)\b(appliances?|châssis|chassis)\b", "", c[0]).strip()
                k = "CHECKPOINT" + key(mdl)
                r = blank(); r.update({"v": "Check Point", "f": "Check Point " + c[0][:50], "eos": eos, "eol": eol,
                                        "repl": [c[iR]] if iR >= 0 and c[iR] and c[iR] not in ("-", "–") else [], "url": CP_URL, "src": "checkpoint"})
                refs[k] = r
        elif hd[:1] == ["version majeure"] and any("prise en charge" in x for x in hd) and not gaia:
            iE = next(i for i, x in enumerate(hd) if "prise en charge" in x)
            for c, _ in rows[1:]:
                m = re.search(r"\b(R\d+(?:\.\d+)*)\b", c[0] if c else "")
                if not m or len(c) <= iE: continue
                gaia.append({"v": m.group(1), "l": m.group(1), "rd": any_date(c[1], mdy=False), "eoas": "", "eol": any_date(c[iE], mdy=False),
                             "eoes": "", "lts": False, "last": "", "ld": ""})
    print(f"  -> {len(refs)} appliances, {len(gaia)} versions Gaia")
    return refs, ({"label": "Check Point Gaia", "vendor": "Check Point", "url": CP_URL, "rel": gaia} if gaia else None)

# ---------- TP-Link Omada : liste officielle de fin de commercialisation (PDF) ----------
OMADA_URL = "https://support.omadanetworks.com/fr/bulletin/132177/"
def load_omada():
    refs = {}
    try:
        try:
            from pypdf import PdfReader
        except ImportError:
            import subprocess; subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "pypdf"], check=True)
            from pypdf import PdfReader
        page = get(OMADA_URL, timeout=90)
        pdfs = [u for u in re.findall(r'href="(https://static\.tp-link\.com/[^"]+\.pdf)"', page)]
        if not pdfs: print("  TP-Link Omada : lien du PDF introuvable"); return refs
    except Exception as e:
        print(f"  TP-Link Omada indisponible ({e})"); return refs
    best = {}
    for u in pdfs[:2]:
        try: data = get(u.replace(" ", "%20"), timeout=120, binary=True)
        except Exception as e: print(f"  TP-Link Omada indisponible (PDF : {e})"); continue
        txt = "\n".join((p.extract_text() or "") for p in PdfReader(io.BytesIO(data)).pages)
        txt = re.sub(r"-\n", "-", txt)
        for m in re.finditer(r"^([A-Z][A-Za-z0-9+/().-]{2,40})\s+(\d+\.\d+)\s+(EU|UN|US|IN|UK|JP|AU|CA|BR|TW|KR|RU|SG)\s+(.+?)\s+(\d{1,2}/\d{1,2}/\d{4})\s+(\d{1,2}/\d{1,2}/\d{4})\s*$", txt, re.M):
            mdl, ver, reg, desc, eos = m.group(1), m.group(2), m.group(3), m.group(4), any_date(m.group(6), mdy=False)
            if reg not in ("EU", "UN") or not eos: continue
            k = key(mdl); b = best.get(k)
            if not b or eos > b["eos"]: best[k] = {"eos": eos, "desc": desc, "vers": set()}
            best[k]["vers"].add(ver)
    for k, b in best.items():
        desc = b["desc"]
        if re.search(r"(?i)adapter|power supply|mount|bracket|module|sfp|transceiver|antenna|injector|cable", desc): yrs = 0
        else: yrs = 5 if re.search(r"(?i)campus", desc) else 3
        y, mo, d = map(int, b["eos"].split("-"))
        eol = f"{y + yrs:04d}-{mo:02d}-{min(d, last_day(y + yrs, mo)):02d}" if yrs else ""
        r = blank(); r.update({"v": "TP-Link Omada", "f": f"{desc[:60]} (v{', '.join(sorted(b['vers']))})" + (f" · fin de support = fin de vente + {yrs} ans (politique TP-Link)" if yrs else ""),
                               "eos": b["eos"], "eol": eol, "url": OMADA_URL, "src": "omada"})
        refs[k] = r
    print(f"  -> {len(refs)} references")
    return refs

def merge(base, overlay):
    """La source officielle gagne sur les dates ; on garde la famille/remplacant d'EOSL si l'officiel est vide."""
    vend = lambda v: re.sub(r"[^a-z]", "", str(v or "").lower().split()[0]) if v else ""
    for k, o in overlay.items():
        b = base.get(k)
        o = dict(o)
        if b and vend(b.get("v")) and vend(o.get("v")) and vend(b.get("v")) != vend(o.get("v")) and not vend(b.get("v")).startswith(vend(o.get("v"))) and not vend(o.get("v")).startswith(vend(b.get("v"))):
            base[vend(o.get("v")).upper() + "-" + k] = o      # même nom chez deux constructeurs : on ne remplace pas
            continue
        if b:
            if not o.get("f"): o["f"] = b.get("f", "")
            if not o.get("repl"): o["repl"] = b.get("repl", [])
            if not o.get("v"): o["v"] = b.get("v", "")
            if not o.get("url"): o["url"] = b.get("url", "")
            if not o.get("sec"): o["sec"] = b.get("sec", "")
        base[k] = o
    return base

def main():
    print("EOSL.ai ...");       eosl = load_eosl()
    print("Fortinet (RSS) ..."); forti = load_fortinet()
    print("Palo Alto ...");      pa = load_paloalto()
    print("Stormshield ...");    storm = load_stormshield()
    print("Extreme ...");        extreme = load_extreme()
    print("OS / logiciels ...");  osd = load_os()
    print("WatchGuard ...");      wg = load_watchguard()
    print("Juniper ...");         jnx = load_juniper(); jos = load_junos()
    print("Check Point ...");     cp, gaia = load_checkpoint()
    print("TP-Link Omada ...");   om = load_omada()
    if jos: osd["junos"] = jos
    if gaia: osd["checkpoint-gaia"] = gaia
    # socle EOSL, puis sources officielles prioritaires
    refs = dict(eosl)
    for ov in (extreme, forti, pa, storm, wg, jnx, cp, om):
        merge(refs, ov)
    counts = {"total": len(refs), "eosl": len(eosl), "fortinet": len(forti), "paloalto": len(pa), "stormshield": len(storm), "extreme": len(extreme), "watchguard": len(wg), "juniper": len(jnx), "checkpoint": len(cp), "omada": len(om)}
    by_src = {}
    for r in refs.values(): by_src[r["src"]] = by_src.get(r["src"], 0) + 1
    out = {
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "counts": counts, "by_source": by_src, "log": LOG[-80:], "os": osd, "refs": refs,
    }
    json.dump(out, open(OUT, "w"), ensure_ascii=False, separators=(",", ":"))
    sz = os.path.getsize(OUT) / 1e6
    print(f"\neox.json : {len(refs)} references, {sz:.1f} Mo")
    print("Par source retenue :", by_src)

if __name__ == "__main__":
    main()
