/* AgentSec Stack — shared runtime
 * - Loads ./links.json (or a data-links path on the script tag)
 * - Upgrades every a[data-tool] to official_url, or to affiliate_url when set,
 *   with rel="sponsored noopener noreferrer" while an affiliate link is active
 * - Renders the Top 5 comparison table on the home page from links.json
 * - Runs the AI/MCP Security Risk & Tool Cost Estimator (home page only)
 * No dependencies. Plain ES2019.
 */
(function () {
  'use strict';

  var script = document.currentScript;
  var LINKS_URL = (script && script.dataset && script.dataset.links) || './links.json';

  /* Fallback data mirrors links.json. Used only if fetch() fails
   * (offline preview, file://, or link config temporarily unreachable). */
  var FALLBACK = {
    updated: '2026-12-26',
    tools: [
      {
        rank: 1, tool_id: 'hol-guard', name: 'HOL Guard',
        category: 'Runtime policy layer · AI agents & MCP',
        tagline: 'Runtime policy layer for AI agents and MCP servers',
        best_for: 'Coding agents and MCP servers that run shell, file and network tool calls',
        pricing: 'Free local (open source) · Cloud from $8/mo',
        why: 'Evaluates supported tool calls before they execute — allow, ask or block — and keeps reviewable receipts. Guard Local is open source, runs offline on the developer machine, and ships adapters for Codex, Claude Code, Cursor, Gemini CLI and OpenClaw.',
        official_url: 'https://hol.org/guard', affiliate_url: '',
        source_url: 'https://hol.org/guard', tags: ['agent runtime', 'MCP', 'open source']
      },
      {
        rank: 2, tool_id: 'turbopentest', name: 'TurboPentest',
        category: 'Agentic AI pentesting · Web apps',
        tagline: 'Agentic AI pentesting starting at $99',
        best_for: 'Founders and teams who need an external pentest report before a launch or audit',
        pricing: 'From $99 per pentest ($99 / $299 / $699)',
        why: 'Self-serve agentic pentest: 14 recon tools plus 4–20 Paladin AI agents validate exploits and chain findings, returning a prioritized report with proof-of-concept and a signed third-party attestation letter — typically in hours, not weeks.',
        official_url: 'https://turbopentest.com', affiliate_url: '',
        source_url: 'https://turbopentest.com/pricing', tags: ['pentest', 'AI agents', 'attestation']
      },
      {
        rank: 3, tool_id: 'decloak', name: 'Decloak',
        category: 'AI web security intelligence · DAST',
        tagline: 'AI-powered web security & DAST scanner',
        best_for: 'Vibe-coded apps, SaaS and small teams that want a free scan first and DAST when ready',
        pricing: 'Free scan · paid plans from $39/mo',
        why: 'Paste a URL and get an 8-layer surface scan in about 15 seconds — headers, scripts, JavaScript CVEs (Retire.js + OSV), tag managers, third-party domains, DNS/TLS and server software CVEs. Enterprise adds active DAST probes and sandboxed AI pentesting (sqlmap, nuclei, jwt_tool and more) with proof-of-exploit evidence.',
        official_url: 'https://decloak.dev', affiliate_url: '',
        source_url: 'https://decloak.dev', tags: ['DAST', 'vibe-coded', 'free scan']
      },
      {
        rank: 4, tool_id: 'jikida', name: 'Jikida.io',
        category: 'Security layer · developers & consultants',
        tagline: 'Security layer for developers and consultants',
        best_for: 'Developers using Claude Code, Cursor or Windsurf who want scanning inside the AI IDE',
        pricing: 'Free tier · from $15/mo billed yearly',
        why: 'Developer-first security layer: live-site pentest, GitHub/GitLab repo scan for exposed secrets, managed WAF, uptime and SSL monitoring. Ships a CLI, SDKs, an MCP server and an agent skill for Claude Code, Cursor and Windsurf, with a free tier that includes one live-site pentest and one repo scan.',
        official_url: 'https://jikida.io', affiliate_url: '',
        source_url: 'https://jikida.io/pricing', tags: ['repo scan', 'MCP server', 'WAF']
      },
      {
        rank: 5, tool_id: 'proton', name: 'Proton',
        category: 'Privacy suite · VPN, Mail, Pass, Drive',
        tagline: 'Privacy suite for the human side of the stack',
        best_for: 'Protecting business email, passwords and recovery channels used to run the whole stack',
        pricing: 'Free · Mail Plus from $3.99/mo (annual)',
        why: 'End-to-end encrypted Mail, Pass password manager, Drive and VPN. The free tier covers 1 GB of storage, one encrypted address and VPN on one device at a time; paid plans add custom domains, more aliases and unlimited VPN.',
        official_url: 'https://proton.me', affiliate_url: '',
        source_url: 'https://proton.me/pricing', tags: ['privacy', 'email', 'password manager']
      }
    ]
  };

  var tools = [];
  var sourceLabel = 'fallback';

  function loadLinks() {
    if (typeof fetch !== 'function') return Promise.resolve(FALLBACK);
    return fetch(LINKS_URL, { cache: 'no-cache' })
      .then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (data) {
        if (!data || !Array.isArray(data.tools) || !data.tools.length) throw new Error('bad links.json shape');
        sourceLabel = 'links.json';
        return data;
      })
      .catch(function (err) {
        if (window.console) console.warn('[AgentSec] links.json unavailable — using built-in official URLs.', err);
        return FALLBACK;
      });
  }

  function hasAffiliate(tool) {
    return !!(tool && typeof tool.affiliate_url === 'string' && tool.affiliate_url.trim().length > 0);
  }

  function linkFor(tool) {
    var aff = hasAffiliate(tool);
    return { href: aff ? tool.affiliate_url.trim() : tool.official_url, affiliate: aff };
  }

  function applyToolLinks(list) {
    var map = {};
    list.forEach(function (t) { map[t.tool_id] = t; });
    Array.prototype.forEach.call(document.querySelectorAll('a[data-tool]'), function (a) {
      var t = map[a.getAttribute('data-tool')];
      if (!t) return;
      var l = linkFor(t);
      a.setAttribute('href', l.href);
      a.setAttribute('target', '_blank');
      a.setAttribute('rel', l.affiliate ? 'sponsored noopener noreferrer' : 'noopener noreferrer');
      a.setAttribute('data-affiliate', l.affiliate ? 'on' : 'off');
      if (l.affiliate && !a.querySelector('.aff-flag')) {
        var flag = document.createElement('span');
        flag.className = 'aff-flag';
        flag.textContent = 'affiliate';
        a.appendChild(flag);
      }
    });
    var affCount = list.filter(hasAffiliate).length;
    Array.prototype.forEach.call(document.querySelectorAll('[data-link-mode]'), function (el) {
      el.textContent = affCount
        ? affCount + ' of ' + list.length + ' tool links are affiliate links (disclosed above).'
        : 'All outbound tool links currently point to official vendor sites (0 affiliate links active).';
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-links-updated]'), function (el) {
      if (el.getAttribute('data-links-updated') === 'auto' && list === tools) {
        el.textContent = 'Config source: ' + sourceLabel + ' · verified 2026-12-26';
      }
    });
  }

  function el(tag, className, text) {
    var n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }

  /* ---------------- Comparison table ---------------- */

  function renderTable(list) {
    var tbody = document.getElementById('tool-table-body');
    if (!tbody) return;
    var sorted = list.slice().sort(function (a, b) { return (a.rank || 99) - (b.rank || 99); });
    tbody.textContent = '';
    sorted.forEach(function (t, i) {
      var tr = document.createElement('tr');

      var tdTool = el('td');
      tdTool.setAttribute('data-label', 'Tool');
      tdTool.appendChild(el('span', 'rank', '#' + String(t.rank || i + 1).padStart(2, '0')));
      var nm = el('div', 'tool-name');
      var nmA = el('a', null, t.name);
      nmA.href = '#tool-' + t.tool_id;
      nmA.style.color = 'inherit';
      nmA.style.textDecoration = 'none';
      nm.appendChild(nmA);
      tdTool.appendChild(nm);
      tdTool.appendChild(el('p', 'tool-tagline', t.tagline || ''));
      tr.appendChild(tdTool);

      var tdCat = el('td', 'cell-cat');
      tdCat.setAttribute('data-label', 'Category');
      tdCat.appendChild(el('span', null, t.category || ''));
      var tags = el('div', 'tags');
      (t.tags || []).forEach(function (tag) { tags.appendChild(el('span', 'tag', tag)); });
      tdCat.appendChild(tags);
      tr.appendChild(tdCat);

      var tdBest = el('td', 'cell-best');
      tdBest.setAttribute('data-label', 'Best for');
      tdBest.textContent = t.best_for || '';
      tr.appendChild(tdBest);

      var tdPrice = el('td');
      tdPrice.setAttribute('data-label', 'Price');
      tdPrice.appendChild(el('span', 'cell-price', t.pricing || ''));
      tr.appendChild(tdPrice);

      var tdWhy = el('td', 'cell-why');
      tdWhy.setAttribute('data-label', 'Why it is here');
      tdWhy.textContent = t.why || '';
      tr.appendChild(tdWhy);

      var tdLink = el('td', 'cell-link');
      tdLink.setAttribute('data-label', 'Link');
      var a = el('a', 'btn btn-primary btn-small', 'Visit site ↗');
      a.href = t.official_url;
      a.setAttribute('data-tool', t.tool_id);
      tdLink.appendChild(a);
      tr.appendChild(tdLink);

      tr.id = 'tool-' + t.tool_id;
      tbody.appendChild(tr);
    });
    applyToolLinks(list);
  }

  /* ---------------- Risk & Tool Cost Estimator ---------------- */

  var RISKS = [
    { key: 'mcp', weight: 15, short: 'MCP servers' },
    { key: 'agents', weight: 20, short: 'Tool-calling agents' },
    { key: 'web', weight: 15, short: 'Public web app' },
    { key: 'vibe', weight: 10, short: 'AI-built app' },
    { key: 'pii', weight: 15, short: 'PII / auth data' },
    { key: 'repos', weight: 10, short: 'Public repos' },
    { key: 'privacy', weight: 5, short: 'Email & accounts' }
  ];
  var TEAM_MOD = { solo: 0, small: 4, mid: 8, large: 12 };
  var TEAM_MULT = { solo: 1, small: 1.15, mid: 1.3, large: 1.5 };

  /* Published starting prices checked 2026-12-26. All five tools have a free
   * or pay-per-use entry point; monthly figures are the cheapest paid tier a
   * team would typically add. */
  var EST = {
    'hol-guard': { monthly: 8, oneTime: 0 },
    'turbopentest': { monthly: 0, oneTime: 99 },
    'decloak': { monthly: 39, oneTime: 0 },
    'jikida': { monthly: 15, oneTime: 0 },
    'proton': { monthly: 3.99, oneTime: 0 }
  };

  function fmtMoney(n) {
    if (n === 0) return '$0';
    var isInt = Math.abs(n - Math.round(n)) < 0.005;
    return '$' + (isInt ? String(Math.round(n)) : n.toFixed(2));
  }

  function readState() {
    var s = { team: 'small' };
    RISKS.forEach(function (r) {
      var box = document.getElementById('risk-' + r.key);
      s[r.key] = !!(box && box.checked);
    });
    var sel = document.getElementById('team-size');
    if (sel && TEAM_MOD[sel.value] !== undefined) s.team = sel.value;
    return s;
  }

  function scoreState(s) {
    var chosen = RISKS.filter(function (r) { return s[r.key]; });
    if (!chosen.length) return { score: 0, level: 'none', label: 'No inputs yet', chosen: chosen };
    var score = 10;
    chosen.forEach(function (r) { score += r.weight; });
    score += TEAM_MOD[s.team] || 0;
    score = Math.min(100, score);
    var level = 'low', label = 'Low';
    if (score >= 75) { level = 'critical'; label = 'Critical'; }
    else if (score >= 50) { level = 'high'; label = 'High'; }
    else if (score >= 25) { level = 'moderate'; label = 'Moderate'; }
    return { score: score, level: level, label: label, chosen: chosen };
  }

  function recommend(s) {
    var recs = [];
    var teamPaidCloud = s.team !== 'solo';

    if (s.mcp || s.agents) {
      var reason;
      if (s.mcp && s.agents) {
        reason = 'Put one policy layer in front of both your MCP servers and agent tool calls: allow, ask or block before execution, with reviewable receipts. Guard Local is free, open source and runs offline.';
      } else if (s.mcp) {
        reason = 'Runtime policy layer for MCP servers: reviews tool calls and risky shell/file actions before they run, and keeps local receipts. Adapters include Codex, Claude Code, Cursor, Gemini CLI and OpenClaw.';
      } else {
        reason = 'Runtime policy layer for coding agents: intercepts supported tool calls (shell, files, package installs) before execution; known threats are blocked and ambiguous actions pause for approval.';
      }
      recs.push({
        tool_id: 'hol-guard', priority: s.agents ? 'core' : 'add', reason: reason,
        monthly: teamPaidCloud ? EST['hol-guard'].monthly : 0, oneTime: 0,
        cost: teamPaidCloud ? 'Free local · Cloud from $8/mo' : 'Free local (open source)'
      });
    }

    if (s.web) {
      recs.push({
        tool_id: 'turbopentest', priority: 'core',
        reason: 'External agentic pentest before launch: 14 recon tools plus 4–20 Paladin AI agents validate real exploits and return a report with proof-of-concept and a signed attestation letter — typically in hours, from $99.',
        monthly: 0, oneTime: EST['turbopentest'].oneTime, cost: 'From $99 per pentest'
      });
    }

    if (s.web || s.vibe) {
      var decloakPaid = s.team === 'mid' || s.team === 'large';
      recs.push({
        tool_id: 'decloak', priority: 'add',
        reason: s.vibe
          ? 'Free 8-layer scan in about 15 seconds that checks vibe-coded platform mistakes (Supabase RLS, Lovable, Base44), exposed JS keys, headers, DNS/TLS and library CVEs. Starter adds AI agent investigation and scheduled scans.'
          : 'Free 8-layer surface scan in about 15 seconds: headers, scripts, JavaScript CVEs, tag managers, third-party domains, DNS/TLS and server CVEs. Enterprise adds active DAST probes and sandboxed AI pentesting with proof-of-exploit evidence.',
        monthly: decloakPaid ? EST['decloak'].monthly : 0, oneTime: 0,
        cost: decloakPaid ? 'Free scan · Starter $39/mo' : 'Free single-page scan'
      });
    }

    if (s.vibe || s.repos || s.web) {
      var jikidaPaid = s.team !== 'solo';
      recs.push({
        tool_id: 'jikida', priority: 'add',
        reason: 'Repository scan for exposed secrets plus live-site pentest; its MCP server and agent skill put the same checks inside Claude Code, Cursor and Windsurf. The free tier includes 1 site, 1 pentest and 1 repo scan.',
        monthly: jikidaPaid ? EST['jikida'].monthly : 0, oneTime: 0,
        cost: jikidaPaid ? 'Free tier · from $15/mo (annual)' : 'Free tier'
      });
    }

    if (s.pii || s.privacy) {
      var protonPaid = s.team !== 'solo';
      recs.push({
        tool_id: 'proton', priority: s.pii ? 'core' : 'add',
        reason: 'Encrypted Mail, Pass, Drive and VPN for the accounts that control the stack — cuts credential reuse, leaked-password and recovery-mail takeover risk. Free tier covers 1 GB and VPN on one device; Mail Plus from $3.99/mo on annual billing.',
        monthly: protonPaid ? EST['proton'].monthly : 0, oneTime: 0,
        cost: protonPaid ? 'Free · Mail Plus $3.99/mo (annual)' : 'Free tier'
      });
    }

    return recs;
  }

  function estimateHours(s) {
    var h = 0;
    if (s.mcp) h += 2;
    if (s.agents) h += 3;
    if (s.web) h += 3;
    if (s.vibe) h += 2;
    if (s.pii) h += 2;
    if (s.repos) h += 1.5;
    if (s.privacy) h += 0.5;
    h = h * (TEAM_MULT[s.team] || 1);
    return Math.round(h);
  }

  var estimatorBound = false;

  function renderEstimator() {
    var box = document.getElementById('estimator-result');
    if (!box) return;
    var s = readState();
    var sc = scoreState(s);
    var recs = recommend(s);
    var toolMap = {};
    tools.forEach(function (t) { toolMap[t.tool_id] = t; });

    var scoreEl = document.getElementById('est-score');
    var levelEl = document.getElementById('est-level');
    var barEl = document.getElementById('est-bar');
    var driversEl = document.getElementById('est-drivers');
    var recsEl = document.getElementById('est-recs');
    var monthlyEl = document.getElementById('est-monthly');
    var hoursEl = document.getElementById('est-hours');
    var noteEl = document.getElementById('est-note');

    scoreEl.textContent = String(sc.score);
    levelEl.textContent = sc.label;
    levelEl.className = 'score-level level-' + sc.level;
    barEl.style.width = sc.score + '%';

    driversEl.textContent = '';
    if (!sc.chosen.length) {
      driversEl.appendChild(el('li', null, 'Nothing selected yet — tick the surfaces you run on the left.'));
    } else {
      sc.chosen.forEach(function (r) {
        var li = el('li', null, r.short + ' +' + r.weight);
        driversEl.appendChild(li);
      });
      driversEl.appendChild(el('li', null, 'Team size +' + (TEAM_MOD[s.team] || 0)));
    }

    recsEl.textContent = '';
    if (!recs.length) {
      recsEl.appendChild(el('p', 'muted', 'No tools matched yet. Select at least one surface to see a recommended stack.'));
    }
    recs.forEach(function (r) {
      var t = toolMap[r.tool_id];
      var card = el('div', 'rec');
      var h4 = el('h4');
      h4.appendChild(el('span', null, t ? t.name : r.tool_id));
      h4.appendChild(el('span', 'priority priority-' + r.priority, r.priority === 'core' ? 'Core pick' : 'Add-on'));
      card.appendChild(h4);
      card.appendChild(el('div', 'rec-cost', r.cost));
      card.appendChild(el('p', null, r.reason));
      var linkRow = el('div', 'rec-link');
      var a = el('a', null, (t ? t.official_url.replace(/^https?:\/\//, '').replace(/\/$/, '') : '') + ' ↗');
      a.href = t ? t.official_url : '#';
      a.setAttribute('data-tool', r.tool_id);
      linkRow.appendChild(a);
      card.appendChild(linkRow);
      recsEl.appendChild(card);
    });

    var monthly = recs.reduce(function (a, r) { return a + r.monthly; }, 0);
    var oneTime = recs.reduce(function (a, r) { return a + r.oneTime; }, 0);
    var costText = monthly > 0
      ? fmtMoney(monthly) + '/mo' + (oneTime ? ' + ' + fmtMoney(oneTime) + ' once' : '')
      : (oneTime ? fmtMoney(oneTime) + ' once' : '$0');
    monthlyEl.textContent = costText;
    hoursEl.textContent = '≈ ' + estimateHours(s) + ' h/mo';

    if (noteEl) {
      var freeCount = recs.length;
      noteEl.textContent = freeCount
        ? 'Every pick has a free or pay-per-use entry point: start at $0/mo and add paid tiers only when you need history, scheduled scans or team seats. Figures are published starting prices checked 2026-12-26.'
        : 'Costs use published starting prices checked 2026-12-26 (HOL Guard, TurboPentest, Decloak, Jikida, Proton). Taxes and seat counts are extra.';
    }

    applyToolLinks(tools);
    box.setAttribute('data-ready', 'true');
  }

  function bindEstimator() {
    if (estimatorBound) return;
    var form = document.getElementById('estimator-form');
    if (!form) return;
    estimatorBound = true;
    form.addEventListener('change', renderEstimator);
    form.addEventListener('input', renderEstimator);
    var reset = document.getElementById('estimator-reset');
    if (reset) {
      reset.addEventListener('click', function (e) {
        e.preventDefault();
        var defaults = { mcp: true, agents: true, web: true, vibe: false, pii: false, repos: false, privacy: false };
        RISKS.forEach(function (r) {
          var box = document.getElementById('risk-' + r.key);
          if (box) box.checked = !!defaults[r.key];
        });
        var sel = document.getElementById('team-size');
        if (sel) sel.value = 'small';
        renderEstimator();
      });
    }
    renderEstimator();
  }

  /* ---------------- Boot ---------------- */

  loadLinks().then(function (data) {
    tools = data.tools;
    window.AgentSecLinks = { source: sourceLabel, tools: tools, updated: data.updated || '2026-12-26' };
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', init);
    } else {
      init();
    }
  });

  function init() {
    renderTable(tools);
    applyToolLinks(tools);
    bindEstimator();
    Array.prototype.forEach.call(document.querySelectorAll('[data-year]'), function (n) {
      n.textContent = '2026';
    });
  }
})();
