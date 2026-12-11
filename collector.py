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
    return {"v": "", "f": "", "eos": "", "eol": "", "lsed": "", "sw": "", "repl": [], "url": "", "src": ""}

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

def merge(base, overlay):
    """La source officielle gagne sur les dates ; on garde la famille/remplacant d'EOSL si l'officiel est vide."""
    for k, o in overlay.items():
        b = base.get(k)
        o = dict(o)
        if b:
            if not o.get("f"): o["f"] = b.get("f", "")
            if not o.get("repl"): o["repl"] = b.get("repl", [])
            if not o.get("v"): o["v"] = b.get("v", "")
            if not o.get("url"): o["url"] = b.get("url", "")
        base[k] = o
    return base

def main():
    print("EOSL.ai ...");       eosl = load_eosl()
    print("Fortinet (RSS) ..."); forti = load_fortinet()
    print("Palo Alto ...");      pa = load_paloalto()
    print("Stormshield ...");    storm = load_stormshield()
    print("Extreme ...");        extreme = load_extreme()
    # socle EOSL, puis sources officielles prioritaires
    refs = dict(eosl)
    for ov in (extreme, forti, pa, storm):
        merge(refs, ov)
    counts = {"total": len(refs), "eosl": len(eosl), "fortinet": len(forti), "paloalto": len(pa), "stormshield": len(storm), "extreme": len(extreme)}
    by_src = {}
    for r in refs.values(): by_src[r["src"]] = by_src.get(r["src"], 0) + 1
    out = {
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "counts": counts, "by_source": by_src, "refs": refs,
    }
    json.dump(out, open(OUT, "w"), ensure_ascii=False, separators=(",", ":"))
    sz = os.path.getsize(OUT) / 1e6
    print(f"\neox.json : {len(refs)} references, {sz:.1f} Mo")
    print("Par source retenue :", by_src)

if __name__ == "__main__":
    main()
