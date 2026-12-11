"""
OSINT extension: live phishing feed analysis

Pulls the current OpenPhish public feed, then for every URL works out:
  - which hosting platform it abuses (Cloudflare Pages, Vercel, Blogspot...)
  - which brand it impersonates (from keywords in the hostname and path)
  - which "kit" or campaign cluster it belongs to (shared naming or path patterns)

Optional --enrich step looks up the attacker-registered domains:
  - domain creation date and registrar (RDAP, the modern replacement for WHOIS)
  - IP address and hosting network / ASN
  - certificate history from Certificate Transparency logs (crt.sh)

Safety: this script never opens the phishing pages themselves. It only reads
the feed and queries public lookup services about the domains. URLs are
"defanged" (hxxp, [.]) in every output file so nothing is clickable.

Usage:
    pip install requests tldextract
    python osint_feed_analysis.py              # classify the live feed
    python osint_feed_analysis.py --enrich     # also run WHOIS/DNS/ASN/cert lookups
    python osint_feed_analysis.py --feed saved_feed.txt   # use a saved snapshot
"""

import argparse
import csv
import re
import socket
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
import tldextract

FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
OUT_DIR = Path("results")

# Use the public suffix list bundled with tldextract (no download needed).
# Private suffixes such as pages.dev count, so "abc.pages.dev" is its own site.
EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

# --- Free hosting / app platforms that attackers abuse --------------------
HOSTING_PLATFORMS = {
    "pages.dev": "Cloudflare Pages",
    "workers.dev": "Cloudflare Workers",
    "trycloudflare.com": "Cloudflare Tunnel",
    "vercel.app": "Vercel",
    "netlify.app": "Netlify",
    "github.io": "GitHub Pages",
    "gitbook.io": "GitBook",
    "blogspot.com": "Blogger",
    "weebly.com": "Weebly",
    "weeblysite.com": "Weebly",
    "square.site": "Square Online",
    "wasmer.app": "Wasmer",
    "bolt.host": "Bolt",
    "edgeone.dev": "Tencent EdgeOne",
    "qrcodechimp.page": "QRCodeChimp",
    "pastehtml.dev": "PasteHTML",
    "sharemyhtml.com": "ShareMyHTML",
    "backblazeb2.com": "Backblaze B2",
    "b-cdn.net": "Bunny CDN",
    "mybluehost.me": "Bluehost",
    "contaboserver.net": "Contabo VPS",
}

# --- Brands, matched on keywords in the hostname or path --------------------
# (brand, sector, regex). Order matters: first match wins.
BRANDS = [
    ("Roblox", "Gaming", r"roblox|roobux|tlsblox"),
    ("Facebook / Meta", "Social media", r"facebook|login-fb|business-(partner|manage)|accountquality"),
    ("WhatsApp", "Social media", r"wh?atsa?pp|whatsup|mywhqtsapp"),
    ("Netflix", "Streaming", r"netflix"),
    ("Discord", "Social media", r"discord"),
    ("Apple iCloud / Find My", "Tech", r"icloud|apple|fmidevice|mapslocalizar|isignesp|trace-location|locationdevice"),
    ("Microsoft", "Tech", r"sharepoint|msn-|outlook|office365"),
    ("Xfinity / Comcast", "Telecom", r"xfinity|xfnity|billxfnty"),
    ("Ledger", "Crypto", r"ledger"),
    ("MetaMask", "Crypto", r"metam|meramask"),
    ("Coinbase", "Crypto", r"coinbase|cuonlogun"),
    ("KuCoin", "Crypto", r"kucoi"),
    ("Gemini", "Crypto", r"gemzim|gemini"),
    ("Kraken", "Crypto", r"kraken"),
    ("Uniswap", "Crypto", r"uniswap"),
    ("Fidelity", "Finance", r"fidelity"),
    ("Sicredi", "Banking", r"sicredi"),
    ("Interbank", "Banking", r"interbank"),
    ("ING", "Banking", r"ing_it"),
    ("Serasa", "Finance", r"serasa"),
    ("Shopee", "E-commerce", r"shopee|hadiah|pemenang|grandprize"),
    ("Allegro", "E-commerce", r"allegro"),
    ("eBay", "E-commerce", r"ebay"),
    ("Airbnb", "Travel", r"airbnb"),
    ("Aramex", "Delivery", r"aramex"),
    ("DHL", "Delivery", r"dhl"),
    ("DPD", "Delivery", r"dpd\."),
    ("Parcel delivery (generic)", "Delivery", r"colis|paket|livraison|delivery/update"),
]

# --- Kit / campaign signatures ----------------------------------------------
# Patterns that link URLs which are almost certainly built by the same kit
# or operator. Each entry: (cluster name, where to look, regex).
KIT_SIGNATURES = [
    ("Pages: date-stamped subdomains (xxxxx-xxx-xxxx-xxxxx-DDMMYYYY-aa)", "host",
     r"^[a-z0-9]{5}-[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{5}-\d{2}-?\d{2}-?\d{4}-aa\.pages\.dev$"),
    ("Pages: '-kxt-' subdomains", "host",
     r"^[a-z]{6,9}-kxt-[a-z]{6,9}-[a-z0-9]{8}\.pages\.dev$"),
    ("Pages: invented-morpheme names (brav/plav/qel/zun/nex...)", "host",
     r"^(?=(?:.*(?:brav|plav|qel|zun|xel|nex|mor|drix|dral)){4})[a-z0-9-]+\.pages\.dev$"),
    ("Pages: three invented words (e.g. kavzelo-rulvani-mavdari)", "host",
     r"^[a-z]{5,9}-[a-z]{5,9}-[a-z]{3,9}(-[a-z0-9]{2,3})?\.pages\.dev$"),
    ("Pages: random alphanumeric subdomains", "host",
     r"^(?=[a-z0-9-]{28,}\.)(?=[a-z0-9-]*\d)(?:[a-z0-9]+-){3,}[a-z0-9]+\.pages\.dev$"),
    ("Workers: '/analysis_workspace/' kit", "path", r"^/analysis_workspace/"),
    ("Apple Find My unlock kit ('isignesp.php')", "path", r"isignesp\.php"),
    ("Short 3-char tracking paths on support-themed domains", "both",
     r"^(track\.assistance-ui\.info|trace-location\.info|supportsite\.help)/[A-Za-z0-9]{3}$"),
    ("Roblox look-alike domains (roblox.com.xx / roblox.ly)", "host",
     r"^(www\.)?roblox\.(com\.(ss|et|pt|gr)|ly)$"),
    ("Crypto wallet typosquats on GitBook", "host", r"\.gitbook\.io$"),
    ("Blogger giveaway / prize pages", "host", r"(hadiah|pemenang|grandprize|shopee).*\.blogspot\.com$"),
    ("Sicredi mirrored panel domains", "host", r"^sicredi\.(empresarial-painel|painel-empresarial)\.com$"),
    ("Aramex mirrored tracking domains", "host", r"^aramex\.w[a-z]-track-au\.com$"),
    ("Long tokenised paths (…m0000100001)", "path", r"m0000100001$"),
    ("'D0 … HD0x.html' path kit", "path", r"D0[A-Za-z0-9]*/[A-Za-z0-9]*HD0[a-z]\.html$"),
]

# Signs that a URL may be a hobby project rather than live phishing.
LIKELY_BENIGN = re.compile(r"netflix-?clone|netflix_demo|task-management", re.I)


def defang(url):
    """Make a URL unclickable for safe sharing: http -> hxxp, '.' -> '[.]'."""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def base_domain(host):
    """Registrable domain, e.g. 'roblox.com.ss' or 'abc.pages.dev'."""
    parts = EXTRACT(host)
    return getattr(parts, "top_domain_under_public_suffix", None) or parts.registered_domain or host


def hosting_platform(host):
    for suffix, name in HOSTING_PLATFORMS.items():
        if host == suffix or host.endswith("." + suffix):
            return name
    return ""  # empty = attacker registered or compromised the domain itself


def brand_for(host, path):
    text = (host + path).lower()
    for brand, sector, pattern in BRANDS:
        if re.search(pattern, text):
            return brand, sector
    return "Unknown", ""


def cluster_for(host, path):
    for name, where, pattern in KIT_SIGNATURES:
        target = {"host": host, "path": path, "both": host + path}[where]
        if re.search(pattern, target):
            return name
    return ""


def load_feed(feed_file):
    if feed_file:
        text = Path(feed_file).read_text()
    else:
        text = requests.get(FEED_URL, timeout=30).text
    return [line.strip() for line in text.splitlines() if line.strip().startswith("http")]


def classify(urls):
    rows = []
    for url in urls:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        brand, sector = brand_for(host, p.path)
        rows.append({
            "url_defanged": defang(url),
            "host": host,
            "base_domain": base_domain(host),
            "scheme": p.scheme,
            "hosting_platform": hosting_platform(host),
            "brand": brand,
            "sector": sector,
            "cluster": cluster_for(host, p.path),
            "possible_false_positive": "yes" if LIKELY_BENIGN.search(host + p.path) else "",
        })
    return rows


# --- Enrichment (needs open internet; run on your own machine) -------------

def rdap_domain(domain):
    """Creation date and registrar from RDAP (structured WHOIS)."""
    r = requests.get(f"https://rdap.org/domain/{domain}", timeout=20)
    if r.status_code != 200:
        return {}
    data = r.json()
    created = next((e["eventDate"] for e in data.get("events", [])
                    if e.get("eventAction") == "registration"), "")
    registrar = ""
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            vcard = ent.get("vcardArray", [None, []])[1]
            registrar = next((v[3] for v in vcard if v[0] == "fn"), "")
    return {"created": created[:10], "registrar": registrar}


def ip_and_network(domain):
    """Resolve the domain to an IP, then look up who announces that IP (ASN)."""
    ip = socket.gethostbyname(domain)
    info = requests.get(f"https://ipinfo.io/{ip}/json", timeout=20).json()
    return {"ip": ip, "asn_org": info.get("org", ""), "ip_country": info.get("country", "")}


def cert_history(domain):
    """Certificates logged for the domain in Certificate Transparency (crt.sh)."""
    r = requests.get("https://crt.sh/", params={"q": domain, "output": "json"}, timeout=60)
    certs = r.json() if r.status_code == 200 and r.text.strip() else []
    if not certs:
        return {"cert_count": 0, "first_cert": "", "issuers": ""}
    issuers = Counter(c.get("issuer_name", "").split("O=")[-1].split(",")[0] for c in certs)
    return {
        "cert_count": len(certs),
        "first_cert": min(c.get("not_before", "") for c in certs)[:10],
        "issuers": "; ".join(name for name, _ in issuers.most_common(2)),
    }


def enrich(rows, limit=40):
    """Enrich up to `limit` attacker-controlled domains (skips shared platforms,
    where WHOIS would only describe Cloudflare, Vercel and so on)."""
    domains = sorted({r["base_domain"] for r in rows if not r["hosting_platform"]})[:limit]
    today = datetime.now(timezone.utc).date()
    results = []
    for i, domain in enumerate(domains, 1):
        print(f"  [{i}/{len(domains)}] {domain}")
        rec = {"domain_defanged": domain.replace(".", "[.]")}
        for step in (rdap_domain, ip_and_network, cert_history):
            try:
                rec.update(step(domain))
            except Exception as exc:  # one failed lookup shouldn't stop the run
                rec.setdefault("errors", "")
                rec["errors"] += f"{step.__name__}: {type(exc).__name__}; "
        if rec.get("created"):
            rec["age_days"] = (today - datetime.fromisoformat(rec["created"]).date()).days
        results.append(rec)
        time.sleep(1.5)  # be polite to free services
    return results


def write_csv(path, rows):
    fields = []
    for r in rows:
        fields += [k for k in r if k not in fields]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def summarize(rows):
    total = len(rows)
    print(f"\nURLs analysed: {total}  (unique hosts: {len({r['host'] for r in rows})})")
    print(f"Served over plain HTTP: {sum(r['scheme'] == 'http' for r in rows)}")
    on_platform = sum(bool(r["hosting_platform"]) for r in rows)
    print(f"On free hosting / app platforms: {on_platform} ({on_platform / total:.0%})")
    for title, key in [("Hosting platforms", "hosting_platform"), ("Brands", "brand"),
                       ("Sectors", "sector"), ("Kit / campaign clusters", "cluster")]:
        print(f"\n--- {title} ---")
        for value, n in Counter(r[key] for r in rows if r[key]).most_common():
            print(f"{n:4}  {value}")
    flagged = sum(bool(r["possible_false_positive"]) for r in rows)
    print(f"\nPossible false positives (clone/demo projects): {flagged}")


def main():
    socket.setdefaulttimeout(15)  # don't hang on dead domains
    ap = argparse.ArgumentParser()
    ap.add_argument("--feed", help="path to a saved feed file instead of downloading")
    ap.add_argument("--enrich", action="store_true", help="run RDAP/DNS/ASN/crt.sh lookups")
    ap.add_argument("--limit", type=int, default=40, help="max domains to enrich")
    args = ap.parse_args()

    OUT_DIR.mkdir(exist_ok=True)
    urls = load_feed(args.feed)
    rows = classify(urls)
    write_csv(OUT_DIR / "feed_classified.csv", rows)
    summarize(rows)

    if args.enrich:
        print("\nEnriching attacker-registered domains...")
        write_csv(OUT_DIR / "domain_enrichment.csv", enrich(rows, args.limit))
        print(f"Saved {OUT_DIR / 'domain_enrichment.csv'}")
    print(f"\nSaved {OUT_DIR / 'feed_classified.csv'}")


if __name__ == "__main__":
    main()
