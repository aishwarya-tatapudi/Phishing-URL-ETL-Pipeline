# Phishing URL ETL Pipeline

A Python ETL (Extract, Transform, Load) pipeline that processes a phishing URL detection dataset, loads it into a SQLite database, and runs SQL aggregation queries to surface risk patterns distinguishing phishing URLs from legitimate ones. It now includes an **OSINT extension** that investigates a live phishing feed: who is being impersonated, which infrastructure is being abused, and which URLs belong to the same campaign.

## What this project does

Phishing detection datasets are usually only used for training ML classifiers. This project instead treats the dataset as a data engineering problem: extract raw feature data, transform it into a labeled, structured format, load it into a queryable database, and use SQL to answer analytical questions about what separates malicious URLs from legitimate ones.
This is a small-scale version of what email providers and browsers do to flag phishing links: using structured data about a URL to detect risk patterns instead of relying on a single signal.

The OSINT extension (`osint_feed_analysis.py`) moves from a static historical dataset to live, open-source threat data, and from "what does phishing look like?" to "what is happening right now, and who is behind it?"

## Pipeline steps

**1. Extract**
Reads `dataset.csv`: 11,055 URL records, each described by 30 binary/categorical features (e.g. `SSLfinal_State`, `having_IP_Address`, `age_of_domain`, `URL_Length`) sourced from a public phishing URL detection dataset.

**2. Transform**
Converts the raw numeric `Result` column (`-1` / `1`) into a readable `label` column (`phishing` / `legitimate`) for clarity in downstream querying.

**3. Load**
Writes the transformed dataset into a local SQLite database (`phishing_analysis.db`), creating a queryable `url_features` table. No server setup required.

**4. Analyze**
Runs SQL aggregation queries directly against the database to answer:
- How many phishing vs. legitimate URLs are in the dataset?
- How do risk signals (SSL state, URL length, domain age) differ by class?
- How many URLs trigger multiple high-risk flags simultaneously?

## Key findings (historical dataset)

| Metric | Legitimate | Phishing |
|---|---|---|
| Count | 6,157 | 4,898 |
| Avg. SSL score | 0.83 | -0.48 |
| Avg. domain age score | 0.17 | -0.07 |
| Avg. URL length score | -0.59 | -0.68 |

- Phishing URLs show a sharply worse average SSL certificate score than legitimate URLs.
- Phishing URLs tend to use newer domains than legitimate ones.
- **193 URLs** simultaneously triggered all three high-risk signals (suspicious IP usage, excessive URL length, and poor SSL state) and were confirmed phishing, demonstrating that combining multiple weak signals can reliably flag high-risk URLs.

---

## OSINT investigation: live phishing infrastructure (Dec 2026)

### Question

Using only open sources, what brands are being targeted by currently reported phishing URLs, what infrastructure are attackers abusing, and can individual URLs be linked into campaigns?

### Scope and sources

- **Source:** OpenPhish public feed (community feed mirrored on GitHub)
- **Snapshot:** 300 URLs, pulled 11 Dec 2026, 01:58 UTC
- **Method:** passive analysis only. The phishing pages themselves were **never visited**. Every URL was parsed and classified by hosting platform, impersonated brand (keywords in hostname and path), and kit or campaign signature (shared naming or path patterns). An optional enrichment step queries RDAP (WHOIS), DNS/ASN and Certificate Transparency (crt.sh) for attacker-registered domains.
- **Handling:** all URLs are defanged (`hxxp`, `[.]`) in output files. Individual victim or lure account identifiers are not published.

### Findings

**1. Attackers overwhelmingly rent infrastructure instead of registering it.**
220 of 300 URLs (73%) sit on free hosting or app platforms rather than attacker-registered domains. Cloudflare Pages alone hosts 143 URLs (48% of the feed), followed by Vercel (18), Blogger (12), Cloudflare Workers (10) and Netlify (6). These platforms give phishing pages free HTTPS and a trusted parent domain, which defeats the classic "new domain, bad certificate" signals from the historical dataset above.

**2. The Cloudflare Pages activity is industrialised.**
134 of the 143 Pages subdomains match one of five machine-generated naming templates, for example:

| Template | URLs | Example (defanged) |
|---|---|---|
| Date-stamped `xxxxx-xxx-xxxx-xxxxx-DDMMYYYY-aa` | 48 | `q6tx9-a2k-bggh-ytvmu-11122026-aa[.]pages[.]dev` |
| Three invented words | 44 | `kavzelo-rulvani-mavdari[.]pages[.]dev` |
| Long random alphanumeric | 21 | `lgtmxvkosm-afcm4zxbzs-aq12n65d6h-lbvaolt[.]pages[.]dev` |
| Invented morphemes (brav/plav/qel/zun/nex) | 17 | `bravplavxelmorquanthium-zunqeldral-nexorith[.]pages[.]dev` |
| `-kxt-` pattern | 4 | `vormora-kxt-qelmavi-c8x2fc51[.]pages[.]dev` |

The date-stamped template embeds a deployment date. 37 of its 48 URLs are stamped 10 or 11 Dec 2026, the day of and day before the snapshot, with 9 more from 7 Dec. That points to an automated pipeline creating fresh subdomains daily to stay ahead of blocklists.

**3. Roblox is the most-impersonated brand, through look-alike country-code domains.**
25 URLs target Roblox, 21 of them on five look-alike domains: `roblox[.]com[.]ss` (7), `roblox[.]com[.]et` (5), `roblox[.]ly` (5), `roblox[.]com[.]pt` (3) and `roblox[.]com[.]gr` (1). They copy Roblox's real URL structure (`/users/<id>/profile`, `/games/...`, `/communities/...`), so a shared link looks like a normal game or profile link. **The same Roblox profile ID appears on both the `.com.et` and `.com.ss` domains**, linking these two domains to one operator.

**4. Several smaller campaigns can be linked by shared kit fingerprints.**
- **Cloudflare Workers `/analysis_workspace/` kit:** 6 URLs across 4 different Workers accounts, all using the same path and the same style of two-word names (`exoneration-clearance`, `compilation-archive`).
- **Apple Find My unlock kit:** the same `isignesp.php` page on 3 separate location-themed domains (`iforg-mapslocalizar[.]top`, `location-fmidevice[.]cfd`, `locationdeviceservice[.]shop`). The Spanish-language naming suggests it targets Spanish speakers. These kits are typically used to unlock stolen iPhones.
- **Crypto wallet typosquats on GitBook:** 5 subdomains imitating Coinbase, MetaMask, KuCoin and Gemini login pages.
- **Mirrored domain pairs:** `sicredi[.]empresarial-painel[.]com` / `sicredi[.]painel-empresarial[.]com` (Brazilian bank Sicredi) and `aramex[.]wd-track-au[.]com` / `aramex[.]wy-track-au[.]com` (parcel delivery).
- **Indonesian giveaway scams on Blogger:** 4 Shopee-themed "prize winner" (*hadiah*, *pemenang*) pages.

**5. Targeting is broad and consumer-focused.**
Among the 89 URLs where a brand could be identified, the leading sectors are gaming (25), social media (13: Facebook/Meta, WhatsApp, Discord), crypto (11 across 7 wallets and exchanges), streaming and delivery (7 each) and banking/finance (7, including Sicredi, Interbank, ING Italy and Fidelity).

### Confidence

| Finding | Confidence | Why |
|---|---|---|
| Free platforms dominate; Cloudflare Pages is #1 | **High** | Directly counted from the feed |
| Pages subdomains are machine-generated | **High** | 134/143 match rigid templates |
| Each template is one operator or kit | **Moderate** | Shared naming is strong but not conclusive; a kit can be sold to many operators |
| Roblox `.com.et` and `.com.ss` domains are linked | **High** | Identical profile ID on both |
| Workers, Find My and mirrored-domain clusters | **Moderate** | Shared paths and naming; not confirmed by hosting or registration data |
| Brand attribution | **Moderate to low** | Keyword-based; e.g. `eurebay[.]biz` was tagged eBay on name alone |

### What I could not verify

- **Brand for 211 of 300 URLs (70%).** Most Pages subdomains carry no brand in the URL, and the lure is only visible in page content, which I deliberately did not load. A sandboxed screenshot service (e.g. urlscan.io) would close this gap.
- **Registration, hosting and certificate data.** The enrichment step (`--enrich`) was written for the 59 attacker-registered domains but not run for this snapshot. Running it adds domain age, registrar, ASN and first-seen certificate date to test the clusters above.
- **False positives.** 8 URLs look like student "Netflix clone" or demo projects on Vercel, Netlify and GitHub Pages. They are flagged in the output and should be manually reviewed before being blocked.
- **Time coverage.** This is a single snapshot of a public feed that is a delayed subset of OpenPhish's commercial data. The trends show what was being reported, not all phishing activity.

### Recommendations (defender view)

- **Don't rely on domain age or SSL alone.** On rented platforms both look clean, so score the subdomain naming pattern and the brand-in-subdomain mismatch as well.
- **Hunt for the templates.** The five Pages patterns above work as detection rules for proxy or DNS logs (e.g. regex on `*.pages.dev`).
- **Report clusters, not single URLs.** Abuse reports to Cloudflare, Vercel and Google (Blogger) are more effective when they show a whole campaign.
- **For brand owners:** monitor country-code look-alikes (`roblox.com.<cc>`) and GitBook or Pages subdomains containing your brand.

### OSINT tools and techniques used

Threat-intel feed collection, URL and domain parsing with the Public Suffix List (`tldextract`), regex-based infrastructure clustering and pivoting on shared identifiers, defanging, and optional RDAP/WHOIS, DNS, ASN (ipinfo) and Certificate Transparency (crt.sh) enrichment.

---

## Tech stack

- **Python**: pandas for data extraction and transformation; requests and tldextract for the OSINT extension
- **SQLite**: lightweight, file-based relational database for the load step
- **SQL**: aggregation, filtering, and grouping queries for analysis

## Files

| File | Description |
|---|---|
| `phishing_pipeline.py` | Main ETL script: extract, transform, load, and query |
| `dataset.csv` | Raw input dataset (30-feature phishing URL data) |
| `phishing_analysis.db` | Generated SQLite database (created when the script runs) |
| `osint_feed_analysis.py` | OSINT extension: live feed collection, classification, clustering and enrichment |
| `results/feed_classified.csv` | Every feed URL (defanged) with hosting platform, brand, sector and cluster |
| `results/domain_enrichment.csv` | RDAP/DNS/ASN/certificate data (created with `--enrich`) |

## How to run

```bash
pip install pandas requests tldextract
python phishing_pipeline.py            # historical dataset analysis
python osint_feed_analysis.py          # classify the live OpenPhish feed
python osint_feed_analysis.py --enrich # add WHOIS/DNS/ASN/certificate lookups
```

The OSINT script never opens phishing pages. It only reads the feed and queries public lookup services about the domains.

## Dataset

Phishing Websites Dataset: 11,055 records, 30 features, sourced from the UCI Machine Learning Repository / Kaggle phishing detection dataset collection. Live data: [OpenPhish](https://openphish.com) public feed.
