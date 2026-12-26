# AgentSec Stack

**Independent Benchmarks & Field Notes on AI Agent, MCP & DevSecOps Security**

Live site: https://ca542023.github.io/ai-sec-stack/
Repo: https://github.com/ca542023/ai-sec-stack

A static affiliate & content hub — plain HTML, CSS and vanilla JavaScript. No build step, no framework, no
analytics, no cookies.

---

## What is in this repository

```
.
├── index.html                              # Home: hero, Top 5 tool comparison, risk & cost estimator, field notes, method
├── links.json                              # Single source of truth for outbound tool links (official + affiliate)
├── assets/
│   ├── styles.css                          # Shared stylesheet (dark security-engineer editorial)
│   ├── app.js                              # Loads links.json, renders the table, runs the estimator
│   ├── favicon.svg
│   └── og-image.png                        # 1200×630 Open Graph card
├── posts/
│   ├── mcp-security-cves-dec-2026.html     # Field Note 01 — three MCP CVEs (Dec 2026)
│   ├── ai-agent-cross-carrier-attacks.html # Field Note 02 — CrossCraft, ATLAS-Scope, DeepMind oversight
│   └── vibe-coding-dast-checklist.html     # Field Note 03 — 12 pre-deploy checks for AI-built apps & MCP servers
├── robots.txt
├── sitemap.xml
├── .nojekyll                               # Tells GitHub Pages to serve files as-is (no Jekyll processing)
├── LAUNCH_COPY.md                          # Ready-to-post launch drafts (X thread, Reddit, LinkedIn)
└── README.md                               # This operator guide
```

### How the site works

- **Comparison table** — `assets/app.js` fetches `./links.json`, sorts by `rank`, and renders the table body
  (`#tool-table-body`). Every link on the site that carries `data-tool="<tool_id>"` (table, estimator,
  article CTAs) is rewritten to the right URL.
- **Link resolution** — if `affiliate_url` is a non-empty string, the link uses it and gets
  `rel="sponsored noopener noreferrer"` plus a visible `affiliate` flag. If it is empty, the link uses
  `official_url` with `rel="noopener noreferrer"`.
- **Fallback** — if `links.json` cannot be fetched (offline preview, `file://`), the script falls back to
  built-in data with the same official URLs and **no** affiliate links.
- **Risk & Tool Cost Estimator** — runs fully in the browser. Checkboxes + team size are scored with editorial
  weights; the result maps to the five tools, sums their published starting prices, and estimates manual hours
  replaced. All assumptions are printed in the UI. No network requests.
- **Commission notes** — `commission_note` in `links.json` is operator information and is **never rendered**
  into the page. Do not add it to any HTML template.

---

## Pasting affiliate links (the only edit you need)

1. Apply to the affiliate program you want (links below).
2. Once approved, copy your referral URL.
3. Open `links.json` and paste it into the matching tool's `affiliate_url` field. Leave the others as `""`.

```json
{
  "tool_id": "hol-guard",
  "official_url": "https://hol.org/guard",
  "affiliate_url": "https://your-referral-link-here",
  "commission_note": "OPERATOR ONLY — never rendered on the site."
}
```

4. Commit and push to `main`. GitHub Pages redeploys automatically in about a minute.
5. Hard-refresh the site and check the disclosure line above the table now reads
   "N of 5 tool links are affiliate links (disclosed above)." and the link shows the `affiliate` flag.

> Rules that keep the site clean and FTC-compliant: the disclosure sentence above the table and in the footer
> must stay visible; the `affiliate` flag must not be hidden; never edit ranking or wording because a program
> approved you; never claim a tool is "total protection".

### Affiliate programs for the five tools (operator notes — verified 2026-12-26)

| Tool | Program page | Terms (check at signup) |
| --- | --- | --- |
| HOL Guard | https://hol.org/guard/affiliates | 25% of net subscription revenue for the first 12 months per referral · 120-day attribution · free to join · $100 min payout via Stripe Connect · 25% off for buyers |
| TurboPentest | https://turbopentest.com/affiliate | 30% recurring commission for 12 months · 60-day cookie · 30-day hold · monthly Wise payouts · instant signup, no approval · 15% off first purchase for buyers |
| Decloak | https://decloak.endorsely.com/ | 30% recurring (lifetime of customer) · 90-day cookie · hosted on Endorsely · third-party listings show $50 min payout, monthly |
| Jikida.io | https://jikida.io/affiliate-program | 30% recurring for the life of the subscription · 60-day cookie · monthly Stripe payouts · no caps |
| Proton | https://proton.me/partners/affiliates | Partners/Affiliates program: tiered commission on new paid subscriptions (30% standard tier shown; up to 100% on 1-month offers) and 30% renewals · $100 payout threshold. Consumer refer-a-friend: $20 credit per subscriber, $1,000 lifetime cap |

Note: **prices and commissions change**. Re-check the program page and the vendor pricing page before relying
on any figure, and update both `links.json` and the article/table text if a price moved.

---

## GitHub Pages deployment

- Repository: `ca542023/ai-sec-stack` (public). The existing CV repo `ca542023/ca542023.github.io` is not touched.
- Pages source: branch `main`, folder `/` (root). `.nojekyll` is present so files are served raw.
- URL: https://ca542023.github.io/ai-sec-stack/
- Every push to `main` triggers a Pages build. To check the build status:

```bash
gh api repos/ca542023/ai-sec-stack/pages/builds/latest --jq '.status + " " + .commit'
```

If Pages ever needs re-enabling:

```bash
gh api -X POST repos/ca542023/ai-sec-stack/pages \
  -f "source[branch]=main" -f "source[path]=/"
```

---

## Editorial rules (do not break these)

1. **Primary sources only.** Every CVE, version range and benchmark figure links to NVD, the GitHub advisory,
   the arXiv paper or the vendor page it came from.
2. **Date every fact.** Prices and capabilities are labelled "checked 2026-12-26". Vendor-stated numbers are
   attributed to the vendor.
3. **FTC disclosure stays visible** above the comparison table and in the footer on every page.
4. **No commission percentages on the public site.** They live only in the `commission_note` field of
   `links.json` and in this README — never rendered into any page.
5. **Zero company / personal leakage.** Do not add employer names, internal systems, email addresses, phone
   numbers, salary, or personal relationships anywhere in this repo. The site says "Independent research. No
   employer affiliation or endorsement is implied."
6. **No income promises.** Estimator outputs are labelled illustrative assumptions.

---

## Adding the next field note

1. Create `posts/<slug>.html` by copying the structure of an existing post (header, `.post-hero`,
   `.post-layout` with `.post-body` + `.toc`, footer, and the `../assets/app.js` script tag with
   `data-links="../links.json"`).
2. Add a card to `index.html` in the `#notes` `.article-grid`.
3. Add the URL to `sitemap.xml` with a new `lastmod`.
4. Add the primary sources section.
5. Commit in small, descriptive commits.

---

## Verification log (2026-12-26)

- Tool URLs verified by fetch/search: HOL Guard (`hol.org/guard`, pricing `hol.org/guard/pricing`),
  TurboPentest (`turbopentest.com`, `turbopentest.com/pricing`), Decloak (`decloak.dev`), Jikida
  (`jikida.io`, `jikida.io/pricing`), Proton (`proton.me`, `proton.me/pricing`).
- CVEs verified against NVD / GitHub advisories: CVE-2026-159434, CVE-2026-159632, CVE-2026-151211.
- Papers verified: arXiv:2612.41397 (CrossCraft), arXiv:2612.40629 (ATLAS-Scope).
- DeepMind Security Oversight Agent post verified: deepmind.google/blog (2026-12-21) plus 12-22 coverage.
- PentestCode campaign verified: CSA Labs research note (2026-12-25) and Censys blog (2026-12-23).
