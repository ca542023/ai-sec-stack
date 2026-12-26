/* AgentSec Stack — MCP Config Scanner · page controller
 * Reads the textarea, calls MCPScanner.analyze() (assets/scanner-core.js) and
 * renders the grade, score and findings. No network calls, no storage: the
 * pasted config only ever lives in this tab's memory.
 */
(function () {
  'use strict';

  var core = window.MCPScanner;
  if (!core) return;

  var input = document.getElementById('config-input');
  var scanBtn = document.getElementById('scan-btn');
  var vulnBtn = document.getElementById('load-vulnerable');
  var hardBtn = document.getElementById('load-hardened');
  var clearBtn = document.getElementById('clear-btn');
  var fileInput = document.getElementById('file-input');
  var statsEl = document.getElementById('input-stats');
  var summaryEl = document.getElementById('scanner-summary');
  var findingsSection = document.getElementById('findings-section');
  var findingsEl = document.getElementById('findings');
  var findingsCountEl = document.getElementById('findings-count');

  if (!input || !summaryEl || !findingsEl) return;

  var SEV_ORDER = core.SEVERITY_ORDER;
  var SEV_LABEL = core.SEVERITY_LABEL;

  function el(tag, className, text) {
    var n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function formatBytes(n) {
    if (n < 1024) return n + ' B';
    return (n / 1024).toFixed(1) + ' KB';
  }

  function updateInputStats() {
    if (!statsEl) return;
    var v = input.value || '';
    var lines = v ? v.split(/\r?\n/).length : 0;
    statsEl.textContent = lines + ' lines · ' + formatBytes(v.length) + ' · local only';
  }

  /* ---------------- summary panel ---------------- */

  function renderSummary(res) {
    clear(summaryEl);
    summaryEl.classList.remove('result-empty');
    summaryEl.setAttribute('data-ready', 'true');

    if (!res.ok) {
      var topErr = el('div', 'result-top');
      topErr.appendChild(el('p', 'eyebrow', 'Scan result'));
      summaryEl.appendChild(topErr);
      summaryEl.appendChild(el('p', 'result-desc', 'Nothing was sent anywhere — the config could not be read as JSON.'));
      var box = el('div', 'error-box', res.error || 'Invalid JSON.');
      box.setAttribute('role', 'alert');
      summaryEl.appendChild(box);
      return;
    }

    // grade + score
    var top = el('div', 'result-top');
    var left = el('div');
    left.appendChild(el('p', 'eyebrow', 'Security grade'));
    var row = el('div', 'grade-row');
    row.appendChild(el('span', 'grade-letter grade-' + (res.grade === '—' ? 'none' : res.grade), res.grade));
    var meta = el('div', 'grade-meta');
    var scoreLine = document.createElement('div');
    scoreLine.appendChild(el('span', 'score-value', String(res.score)));
    scoreLine.appendChild(document.createTextNode(' '));
    scoreLine.appendChild(el('span', 'score-max', '/ 100'));
    meta.appendChild(scoreLine);
    var lvl = el('span', 'score-level level-' + gradeLevel(res.grade), res.gradeLabel);
    meta.appendChild(lvl);
    row.appendChild(meta);
    left.appendChild(row);
    top.appendChild(left);
    summaryEl.appendChild(top);

    var meter = el('div', 'meter meter-' + gradeLevel(res.grade));
    meter.setAttribute('role', 'img');
    meter.setAttribute('aria-label', 'Security score ' + res.score + ' out of 100');
    var bar = document.createElement('i');
    bar.style.width = res.score + '%';
    meter.appendChild(bar);
    summaryEl.appendChild(meter);
    var scale = el('div', 'meter-scale');
    scale.setAttribute('aria-hidden', 'true');
    ['0 F', '25', '50', '75', '100 A'].forEach(function (t) { scale.appendChild(el('span', null, t)); });
    summaryEl.appendChild(scale);

    summaryEl.appendChild(el('p', 'result-desc', res.gradeDesc));

    if (res.lenient) {
      summaryEl.appendChild(el('span', 'result-flag', 'Parsed as JSONC — comments / trailing commas tolerated'));
    }

    // severity counts
    var counts = el('div', 'sev-counts');
    ['critical', 'high', 'medium', 'low'].forEach(function (sev) {
      var n = res.counts[sev] || 0;
      var cell = el('div', 'sev-count sev-' + sev + (n ? '' : ' zero'));
      cell.appendChild(el('b', null, String(n)));
      cell.appendChild(el('span', null, SEV_LABEL[sev]));
      counts.appendChild(cell);
    });
    summaryEl.appendChild(counts);

    // server numbers
    var grid = el('div', 'summary-grid');
    [['Servers found', String(res.serverCount)], ['Enabled', String(res.enabledCount)], ['Allowlisted', String(res.allowlistCount) + ' / ' + res.enabledCount]].forEach(function (pair) {
      var d = document.createElement('div');
      d.appendChild(el('b', null, pair[1]));
      d.appendChild(el('span', null, pair[0]));
      grid.appendChild(d);
    });
    summaryEl.appendChild(grid);

    // top priorities
    var actionable = res.findings.filter(function (f) { return f.severity === 'critical' || f.severity === 'high'; });
    if (actionable.length) {
      summaryEl.appendChild(el('h3', null, 'Fix first'));
      var ol = el('ul', 'priority-list');
      actionable.slice(0, 3).forEach(function (f, i) {
        var li = document.createElement('li');
        var a = document.createElement('a');
        a.href = '#' + f.id;
        a.appendChild(el('span', 'pl-num', '0' + (i + 1)));
        a.appendChild(el('span', null, f.title));
        li.appendChild(a);
        ol.appendChild(li);
      });
      summaryEl.appendChild(ol);
    } else if (res.serverCount > 0) {
      summaryEl.appendChild(el('p', 'result-desc', 'No Critical or High findings in the checks we run. Scroll down to see the lowest-severity notes, and remember this is static analysis of the config text only.'));
    }
  }

  function gradeLevel(grade) {
    if (grade === 'A' || grade === 'B') return 'low';
    if (grade === 'C') return 'moderate';
    if (grade === 'D') return 'high';
    if (grade === 'F') return 'critical';
    return 'none';
  }

  /* ---------------- findings ---------------- */

  function copyText(btn, text) {
    function done(ok) {
      btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
      btn.classList.toggle('copied', ok);
      window.setTimeout(function () {
        btn.textContent = 'Copy';
        btn.classList.remove('copied');
      }, 1600);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(fallbackCopy(text)); });
    } else {
      done(fallbackCopy(text));
    }
  }

  function fallbackCopy(text) {
    try {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (e) { return false; }
  }

  function renderFindingCard(f) {
    var card = el('article', 'finding sev-' + f.severity);
    card.id = f.id;
    card.setAttribute('data-rule', f.rule || '');

    var head = el('div', 'finding-head');
    head.appendChild(el('span', 'sev-tag sev-' + f.severity, f.severityLabel || SEV_LABEL[f.severity] || f.severity));
    head.appendChild(el('h3', null, f.title));
    var metaText = (f.server ? 'server: ' + f.server : 'config-level') + ' · line ' + f.line;
    if (f.alsoLines && f.alsoLines.length) metaText += ' · also line' + (f.alsoLines.length > 1 ? 's ' : ' ') + f.alsoLines.join(', ');
    head.appendChild(el('span', 'finding-meta', metaText));
    card.appendChild(head);

    if (f.evidence) {
      card.appendChild(el('div', 'finding-evidence', f.evidence));
    }
    if (f.detail) {
      card.appendChild(el('p', 'finding-detail', f.detail));
    }

    if (f.fix) {
      var fix = el('div', 'fix');
      var fixHead = el('div', 'fix-head');
      fixHead.appendChild(el('span', 'mono', 'Suggested fix'));
      var btn = el('button', 'copy-btn', 'Copy');
      btn.type = 'button';
      btn.setAttribute('aria-label', 'Copy suggested fix for: ' + f.title);
      btn.addEventListener('click', function () { copyText(btn, f.fix); });
      fixHead.appendChild(btn);
      fix.appendChild(fixHead);
      var pre = document.createElement('pre');
      var code = document.createElement('code');
      code.textContent = f.fix;
      pre.appendChild(code);
      fix.appendChild(pre);
      if (f.fixNote) fix.appendChild(el('p', 'fix-note', f.fixNote));
      card.appendChild(fix);
    }
    return card;
  }

  function renderFindings(res) {
    clear(findingsEl);
    if (!res.ok) {
      if (findingsSection) findingsSection.hidden = true;
      return;
    }
    var total = res.findings.length;
    if (findingsSection) findingsSection.hidden = false;
    if (findingsCountEl) {
      findingsCountEl.textContent = total
        ? total + ' finding' + (total > 1 ? 's' : '') + ' across ' + res.serverCount + ' server' + (res.serverCount === 1 ? '' : 's')
        : 'No findings across ' + res.serverCount + ' server' + (res.serverCount === 1 ? '' : 's');
    }
    if (!total) {
      var note = el('div', 'clean-note');
      note.appendChild(el('b', null, 'Clean. '));
      note.appendChild(document.createTextNode('Nothing matched in the seven checks above: secrets, unpinned packages, plaintext endpoints, broad paths, dangerous flags, server count and inline args. That is a good sign for the config text — not a proof of runtime safety, so keep approval prompts on and pin versions when you upgrade.'));
      findingsEl.appendChild(note);
      return;
    }

    SEV_ORDER.forEach(function (sev) {
      var list = res.findings.filter(function (f) { return f.severity === sev; });
      if (!list.length) return;
      var group = el('section', 'finding-group');
      group.setAttribute('aria-label', SEV_LABEL[sev] + ' findings');
      var title = el('h3', 'group-title');
      title.appendChild(el('span', 'sev-tag sev-' + sev, sev === 'info' ? 'Note' : SEV_LABEL[sev]));
      title.appendChild(el('span', 'group-count', String(list.length)));
      group.appendChild(title);
      list.forEach(function (f) { group.appendChild(renderFindingCard(f)); });
      findingsEl.appendChild(group);
    });
  }

  /* ---------------- actions ---------------- */

  function scan() {
    updateInputStats();
    var res;
    try {
      res = core.analyze(input.value);
    } catch (e) {
      res = { ok: false, error: 'Scanner error: ' + (e && e.message ? e.message : String(e)) };
    }
    window.__scannerLastResult = res;
    renderSummary(res);
    renderFindings(res);
    return res;
  }

  function loadSample(text) {
    input.value = text;
    input.scrollTop = 0;
    updateInputStats();
    var res = scan();
    if (window.matchMedia && window.matchMedia('(max-width: 960px)').matches) {
      summaryEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
    return res;
  }

  var formEl = document.getElementById('scanner-form');
  if (formEl) formEl.addEventListener('submit', function (e) { e.preventDefault(); scan(); });
  if (scanBtn) scanBtn.addEventListener('click', function () { scan(); });
  if (vulnBtn) vulnBtn.addEventListener('click', function () { loadSample(core.samples.vulnerable); });
  if (hardBtn) hardBtn.addEventListener('click', function () { loadSample(core.samples.hardened); });
  if (clearBtn) {
    clearBtn.addEventListener('click', function () {
      input.value = '';
      updateInputStats();
      clear(findingsEl);
      if (findingsSection) findingsSection.hidden = true;
      clear(summaryEl);
      summaryEl.classList.add('result-empty');
      summaryEl.removeAttribute('data-ready');
      summaryEl.appendChild(el('p', 'eyebrow', 'Security grade'));
      summaryEl.appendChild(el('p', 'result-desc', 'Paste a config on the left and press Scan config — or load the sample vulnerable config to see what the report looks like.'));
      var ol = el('ol', 'empty-steps');
      ['Nothing leaves this tab: no upload, no localStorage, no cookies.', 'Secrets are masked in the report — copy buttons never repeat the raw value.', 'Every finding includes a copyable fixed snippet.'].forEach(function (t) { ol.appendChild(el('li', null, t)); });
      summaryEl.appendChild(ol);
      input.focus();
    });
  }
  if (fileInput) {
    fileInput.addEventListener('change', function () {
      var file = fileInput.files && fileInput.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function () { loadSample(String(reader.result || '')); };
      reader.onerror = function () {
        summaryEl.appendChild(el('div', 'error-box', 'Could not read that file in the browser. Paste its contents instead.'));
      };
      reader.readAsText(file);
      fileInput.value = '';
    });
  }
  input.addEventListener('keydown', function (e) {
    if ((e.metaKey || e.ctrlKey) && (e.key === 'Enter' || e.key === 'e')) {
      e.preventDefault();
      scan();
    }
  });
  input.addEventListener('input', updateInputStats);

  updateInputStats();

  /* Live preview: if a shared link carries #sample-vulnerable or #sample-hardened, load it. */
  if (window.location.hash === '#sample-vulnerable') loadSample(core.samples.vulnerable);
  else if (window.location.hash === '#sample-hardened') loadSample(core.samples.hardened);
})();
