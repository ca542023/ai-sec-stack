# Launch Copy — AgentSec Stack (Issue 01, 2026-12-26)

Ready-to-post drafts for the launch. Keep the disclosure line in every post that carries a site link.
Site: https://ca542023.github.io/ai-sec-stack/

> Filled-in facts are verified (NVD, GitHub advisories, arXiv, DeepMind blog, CSA Labs / Censys, vendor pages).
> If you change the date or add a link with an active affiliate URL, keep the "affiliate links are disclosed" note.

---

## 1) X / Twitter thread

**1/**
Three MCP CVEs landed between Dec 17 and Dec 25, 2026.

Different languages, different frameworks, one shared mistake: the code trusted *where a request came from* as if it were *who asked*.

Wrote up the mechanics, fixed versions, and a test checklist. 🧵

**2/**
CVE-2026-159434 — OpenClaw mcporter (0.11.0 to <0.20.1)

`serve --http` routes `/mcp` without checking `Host` or `Origin` and without auth.

DNS rebinding → any website can call bridged MCP tools with arbitrary args — including reading/writing local files.

Fixed in 0.20.1. stdio-only users not exposed.

**3/**
CVE-2026-159632 — @yawlabs/fetch-mcp (0.3.0 to <0.7.1)

`httpRequest()` / `sendHop()` skip validation for literal-IP redirect hops.

Prompt injection → fetch a URL → `302 Location: http://169.254.169.254/...` → instance creds or internal services.

CVSS 4.0: 8.3 High. Fixed in 0.7.1.

**4/**
CVE-2026-151211 — Sylius MCP Server Plugin (0.3.0–0.3.1)

Base URL built from `getSchemeAndHttpHost()` on every call. Image downloads follow whatever URL the API returns.

Unauthenticated SSRF. Default `allowed_hosts` compares hostname only → any port passes.

CVSS 4.0: 7.7 High. Fixed in 0.4.0.

**5/**
Same week, the offensive side: Censys ARC (via CSA Labs, Dec 25) documented an operator using the AI pentest agent PentestCode.

~38 hours → 36 target domains, 604 hosts, 5 download sites serving a Windows loader. Persistence in DB triggers + a 150-second watchdog.

**6/**
The takeaway from all four: don't rely on the model refusing.

Decide at the concrete tool call — Host/Origin allowlist, bind 127.0.0.1, re-validate every redirect hop, never derive a URL from the Host header, keep receipts of allow/block decisions.

**7/**
I put the full write-up — plus two more field notes (CrossCraft's 50.8% cross-carrier ASR, ATLAS-Scope memory receipts, DeepMind's code-first oversight agent) — and a small risk/cost estimator for these five tools on one site:

https://ca542023.github.io/ai-sec-stack/

**8/**
Disclosure: the site has affiliate links, clearly marked, and they don't change the ranking or the technical notes. No email gate, no signup. Corrections welcome — issues on GitHub: https://github.com/ca542023/ai-sec-stack

---

## 2) Reddit — r/netsec or r/cybersecurity (self-post, technical first)

**Title:** Three MCP CVEs in one week: DNS rebinding into a local MCP bridge, literal-IP redirect SSRF, Host-header SSRF — mechanics, patches, and a test checklist

**Body:**

Three MCP-related advisories were published Dec 17–25, 2026. All three are the same class of mistake — trusting the request envelope (hostname, IP, header) as authorization. Summarised from the primary records, with a checklist at the end.

**1. CVE-2026-159434 — OpenClaw mcporter (0.11.0 → <0.20.1, fixed 0.20.1)**
`serve --http` exposes a local MCP bridge. `serveHttp()` accepted `/mcp` requests without checking `Host` or `Origin` and without authentication. Default bind is 127.0.0.1, but DNS rebinding from a malicious web page flips a domain to 127.0.0.1 and bypasses the browser's same-origin policy. Attackers can pass arbitrary arguments to bridged tools — including reading and writing local files. CVSS 4.0 7.6 High (3.1 6.8), CWE-346. stdio-only users are not exposed. 0.20.1 adds strict host/origin checks, returns 403 for unlisted container/LAN/reverse-proxy hostnames, and adds `--allow-host` for custom hosts.

**2. CVE-2026-159632 — @yawlabs/fetch-mcp (0.3.0 → <0.7.1, fixed 0.7.1)**
`httpRequest()` and `sendHop()` validated redirect targets but skipped validation for literal-IP redirect hops. Prompt injection → agent fetches attacker URL → 302 to loopback/private/cloud-metadata address → read response. CVSS 4.0 8.3 High (3.1 7.4), CWE-918. Fixed in 0.7.1 (commit 12363b4).

**3. CVE-2026-151211 — Sylius MCP Server Plugin (0.3.0–0.3.1, fixed 0.4.0)**
`RequestAwareShopApiClient` set `base_uri` from `$currentRequest->getSchemeAndHttpHost()` on every call, ignoring the configured env var. Product image downloads followed URLs from the API response with no scheme/destination check. Unauthenticated SSRF. Default `symfony/mcp-bundle` `allowed_hosts` compares hostname only (any port passes); with `allowed_hosts: false`/`['*']` or a trusted proxy forwarding `X-Forwarded-Host`, any host passes. CVSS 4.0 7.7 High. 0.4.0 always uses `SYLIUS_MCP_SERVER_API_SHOP_BASE_URI` and routes non-origin image requests through Symfony's `NoPrivateNetworkHttpClient`.

**What I'd test on your own MCP setup**
- Any `mcporter serve --http` (or similar local bridge) running? Upgrade and add Host/Origin allowlist + auth; prefer stdio; prune bridged servers (`mcporter config list`).
- DNS rebinding probe from a browser page on a domain that resolves to 127.0.0.1 → POST `tools/call` to the bridge. Expect 403 / no route.
- Redirect-hop test: `302 → http://127.0.0.1:PORT/`, `http://169.254.169.254/latest/meta-data/`, `http://[::1]:PORT/`. Every hop must be re-validated.
- Numeric IP forms (decimal 2130706433, octal, hex) — normalise before comparing.
- `Host: 127.0.0.1:9000` and `X-Forwarded-Host: internal.local` — the backend base URL must not change.
- Put a runtime policy layer before tool execution and log allow/ask/block receipts.

**Related from the same week** (context, not required reading): Censys ARC / CSA Labs documented a PentestCode operator campaign — ~38h, 36 domains / 604 hosts, 5 download sites serving a loader, persistence via DB triggers and a 150s watchdog. Also two arXiv papers on agent defense: CrossCraft (arXiv:2612.41397 — cross-carrier composition attacks, 50.8% ASR, 100% evasion of single-carrier detectors) and ATLAS-Scope (arXiv:2612.40629 — memory permission amplification; argument-level authorization receipts, 0.84% avg UTCS).

I wrote the longer versions up with links to every NVD record / advisory / paper here: https://ca542023.github.io/ai-sec-stack/

Disclosure: that site has affiliate links (clearly marked above the table and in the footer); they don't affect the ranking or the technical notes. If mods prefer, ask in the comments and I'll paste the full text of the CVE write-up directly.

**Suggested flair:** Discussion / Research. Reply to comments with specifics from NVD/advisories, not the site link.

---

## 3) LinkedIn note

Started a side project this week: **AgentSec Stack** — independent field notes and benchmarks on AI agent, MCP and DevSecOps security.

The first issue is a December 2026 snapshot:

• Three MCP CVEs in one week — OpenClaw mcporter (DNS rebinding into a local MCP bridge), @yawlabs/fetch-mcp (literal-IP redirect SSRF) and the Sylius MCP plugin (Host-header SSRF). Same root cause three times: network location treated as authorization.
• CrossCraft (arXiv:2612.41397): two components that each pass review break a data boundary 50.8% of the time when combined — single-carrier scanners are 100% evaded.
• ATLAS-Scope (arXiv:2612.40629): "memory is not permission" — argument-level authorization receipts take unauthorized tool calls to 0.84% average.
• Google DeepMind's Security Oversight Agent: deterministic code settled 65.5% of 30M+ live tool calls without an LLM, median <1 ms.

Also on the site: a Top 5 comparison of security / AI pentesting tools (HOL Guard, TurboPentest, Decloak, Jikida.io, Proton) with a live risk & cost estimator, and a 12-point pre-deploy checklist for AI-built apps and MCP servers.

Everything is dated and linked to primary sources (NVD, GitHub advisories, arXiv, vendor docs). Views are my own; no employer affiliation implied. Affiliate links, where present, are disclosed and do not change ranking.

Read it here: https://ca542023.github.io/ai-sec-stack/

---

## Posting checklist

- [ ] Post the X thread from the account that owns the repo (`@choijaewon307` or a dedicated project handle).
- [ ] On Reddit, prefer a text-first post and answer technical questions from the NVD/advisory text; do not drop the link in the first comment if the sub rule requires a minimum age/karma.
- [ ] LinkedIn: add the link in the post body (not only in comments) and keep the affiliation line.
- [ ] After posting, update `links.json` only if an affiliate program has approved you — re-verify that the disclosure line renders correctly on the live site.
- [ ] Do not cross-post identical text to multiple subreddits within minutes; space posts out and adapt the title.
