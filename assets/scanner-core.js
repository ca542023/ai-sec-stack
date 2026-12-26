/* AgentSec Stack — MCP Config Security Scanner · core analyzer
 * Pure JavaScript. No DOM, no network, no storage. Safe to run in a browser or in Node:
 *   browser: window.MCPScanner
 *   node:    module.exports
 *
 * Design notes
 * - The original config text is never mutated; all report output is derived in memory.
 * - Secret values are masked (first 4 / last 4 chars) before they enter a finding.
 * - Fixed snippets never repeat the secret: they reference ${env:NAME} instead.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.MCPScanner = factory();
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var DEDUCT = { critical: 35, high: 18, medium: 9, low: 4, info: 0 };
  var SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
  var SEVERITY_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

  var CHECKS = [
    { id: 'secrets', name: 'Hardcoded secrets & tokens', desc: 'API keys, PATs, Slack tokens, AWS keys, JWTs, Bearer / Basic headers, passwords and credentialed connection strings in env, args, headers or URLs. Values are masked in output.' },
    { id: 'unpinned', name: 'Unpinned package execution', desc: 'npx / bunx / pnpm dlx / yarn dlx / npm exec, uvx (uv tool run), pipx run and docker run images that resolve to "@latest" or have no version pin.' },
    { id: 'insecure-transport', name: 'Plaintext endpoints', desc: 'http:// or ws:// URLs to anything other than localhost — remote MCP bridges and every Authorization header in cleartext.' },
    { id: 'broad-path', name: 'Overly broad filesystem access', desc: 'Mounts or arguments rooted at /, /Users, /home, ~, C:\\, /etc and similar system folders — plus secret stores like ~/.ssh, ~/.aws and the Docker socket.' },
    { id: 'dangerous-exec', name: 'Dangerous execution & auto-approval', desc: '--dangerously-* flags, autoApprove: ["*"], allowAll, shell: true, sudo, --privileged, --no-sandbox, disabled TLS verification and pipe-to-shell downloads.' },
    { id: 'too-many-servers', name: 'Excessive servers without allowlist', desc: 'Six or more enabled MCP servers (or twelve+) and no per-server tool allowlist, so every tool each server exposes is callable.' },
    { id: 'env-indirection', name: 'Secrets inline in args', desc: 'Credentials passed as CLI arguments or inside a connection string instead of being injected through env / a secret store.' }
  ];

  /* ------------------------------------------------------------------ */
  /* Small helpers                                                        */
  /* ------------------------------------------------------------------ */

  function isObj(v) { return !!v && typeof v === 'object' && !Array.isArray(v); }

  function escPtr(k) { return String(k).replace(/~/g, '~0').replace(/\//g, '~1'); }

  function ptr(parts) {
    if (!parts || !parts.length) return '';
    var out = '';
    for (var i = 0; i < parts.length; i++) out += '/' + escPtr(parts[i]);
    return out;
  }

  function getAt(root, parts) {
    var cur = root;
    for (var i = 0; i < parts.length; i++) {
      if (cur === null || cur === undefined) return undefined;
      cur = cur[parts[i]];
    }
    return cur;
  }

  function escRe(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  function shallowClone(o) {
    var c = {};
    if (isObj(o)) Object.keys(o).forEach(function (k) { c[k] = o[k]; });
    return c;
  }

  function copyEnv(env, key, value) {
    var c = isObj(env) ? shallowClone(env) : {};
    if (key) c[key] = value;
    return c;
  }

  function basename(token) {
    var t = String(token || '');
    var s = Math.max(t.lastIndexOf('/'), t.lastIndexOf('\\'));
    return s >= 0 ? t.slice(s + 1) : t;
  }

  /* Tokenize a command line string. Supports single/double quotes and backslash escapes. */
  function splitArgs(str) {
    var out = [], cur = '', q = null, i = 0, s = String(str || '');
    while (i < s.length) {
      var c = s[i];
      if (q) {
        if (c === '\\' && q === '"' && i + 1 < s.length) { cur += s[i + 1]; i += 2; continue; }
        if (c === q) { q = null; i++; continue; }
        cur += c; i++; continue;
      }
      if (c === '"' || c === "'") { q = c; i++; continue; }
      if (/\s/.test(c)) {
        if (cur) { out.push(cur); cur = ''; }
        i++; continue;
      }
      cur += c; i++;
    }
    if (cur) out.push(cur);
    return out;
  }

  function maskSecret(value) {
    var s = String(value == null ? '' : value);
    var m = /^(Bearer|Basic|Token|ApiKey|Authorization:)\s+/i.exec(s);
    var prefix = m ? m[0] : '';
    var v = prefix ? s.slice(prefix.length) : s;
    if (v.length <= 8) return prefix + '•••••••• (' + v.length + ' chars)';
    return prefix + v.slice(0, 4) + '••••••••' + v.slice(-4) + ' (' + v.length + ' chars)';
  }

  /* ------------------------------------------------------------------ */
  /* JSONC tolerance + parse error description                            */
  /* ------------------------------------------------------------------ */

  function normalizeSource(text) {
    var s = String(text == null ? '' : text);
    if (s.charCodeAt(0) === 0xFEFF) s = ' ' + s.slice(1);
    return s;
  }

  /* Replace comments and trailing commas with spaces, keeping every other
   * character at its original offset so line numbers stay accurate. */
  function stripJsonc(src) {
    var out = src.split(''), i = 0, n = src.length, inStr = false;
    while (i < n) {
      var c = src[i];
      if (inStr) {
        if (c === '\\') { i += 2; continue; }
        if (c === '"') inStr = false;
        i++; continue;
      }
      if (c === '"') { inStr = true; i++; continue; }
      if (c === '/' && src[i + 1] === '/') {
        while (i < n && src[i] !== '\n') { out[i] = ' '; i++; }
        continue;
      }
      if (c === '/' && src[i + 1] === '*') {
        out[i] = ' '; out[i + 1] = ' '; i += 2;
        while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
          if (src[i] !== '\n' && src[i] !== '\r') out[i] = ' ';
          i++;
        }
        if (i < n) { out[i] = ' '; if (i + 1 < n) out[i + 1] = ' '; i += 2; }
        continue;
      }
      i++;
    }
    var t = out.join(''), out2 = t.split(''), j = 0, inS = false;
    while (j < n) {
      var ch = t[j];
      if (inS) {
        if (ch === '\\') { j += 2; continue; }
        if (ch === '"') inS = false;
        j++; continue;
      }
      if (ch === '"') { inS = true; j++; continue; }
      if (ch === ',') {
        var k = j + 1;
        while (k < n && /\s/.test(t[k])) k++;
        if (t[k] === '}' || t[k] === ']') out2[j] = ' ';
      }
      j++;
    }
    return out2.join('');
  }

  /* Strict mini JSON parser used only to locate the first syntax error when the
   * engine's JSON.parse message carries no position (e.g. some Safari/WebKit builds). */
  function jsonErrorPosition(text) {
    var i = 0, n = text.length;
    function ws() { while (i < n) { var c = text[i]; if (c === ' ' || c === '\t' || c === '\n' || c === '\r') i++; else break; } }
    function fail(msg) { var e = new Error(msg); e.pos = i; throw e; }
    function str() {
      i++;
      while (i < n) {
        var c = text[i];
        if (c === '"') { i++; return; }
        if (c === '\\') { i += 2; continue; }
        if (c === '\n' || c === '\r') fail('Unterminated string — missing closing quote');
        i++;
      }
      fail('Unterminated string — missing closing quote');
    }
    function num() {
      var start = i;
      if (text[i] === '-') i++;
      while (i < n && text[i] >= '0' && text[i] <= '9') i++;
      if (text[i] === '.') { i++; while (i < n && text[i] >= '0' && text[i] <= '9') i++; }
      if (text[i] === 'e' || text[i] === 'E') {
        i++; if (text[i] === '+' || text[i] === '-') i++;
        while (i < n && text[i] >= '0' && text[i] <= '9') i++;
      }
      if (i === start) fail('Unexpected character');
    }
    function value(depth) {
      if (depth > 200) fail('Nesting too deep');
      ws();
      var c = text[i];
      if (c === undefined) fail('Unexpected end of input — a value is missing');
      if (c === '{') {
        i++; ws();
        if (text[i] === '}') { i++; return; }
        for (;;) {
          ws();
          if (text[i] === '}') fail('Trailing comma before "}"');
          if (text[i] !== '"') fail(text[i] === undefined ? 'Unexpected end of input — missing "}"' : 'Expected a property name in double quotes');
          str(); ws();
          if (text[i] !== ':') fail('Expected ":" after property name');
          i++; value(depth + 1); ws();
          if (text[i] === ',') { i++; continue; }
          if (text[i] === '}') { i++; return; }
          if (text[i] === undefined) fail('Unexpected end of input — missing "}"');
          fail('Expected "," or "}"');
        }
      }
      if (c === '[') {
        i++; ws();
        if (text[i] === ']') { i++; return; }
        for (;;) {
          ws();
          if (text[i] === ']') fail('Trailing comma before "]"');
          value(depth + 1); ws();
          if (text[i] === ',') { i++; continue; }
          if (text[i] === ']') { i++; return; }
          if (text[i] === undefined) fail('Unexpected end of input — missing "]"');
          fail('Expected "," or "]"');
        }
      }
      if (c === '"') { str(); return; }
      if (text.slice(i, i + 4) === 'true') { i += 4; return; }
      if (text.slice(i, i + 5) === 'false') { i += 5; return; }
      if (text.slice(i, i + 4) === 'null') { i += 4; return; }
      if (c === '-' || (c >= '0' && c <= '9')) { num(); return; }
      fail('Unexpected character ' + JSON.stringify(c));
    }
    try {
      value(0); ws();
      if (i < n) fail('Unexpected text after the JSON value');
      return null;
    } catch (e) {
      if (e && e.pos !== undefined) return { pos: e.pos, reason: e.message };
      return null;
    }
  }

  function describeJsonError(err, text) {
    var msg = String((err && err.message) || 'Invalid JSON');
    var idx = -1, reason = '';
    var m = /position (\d+)/i.exec(msg);
    if (m) {
      idx = Number(m[1]);
      var lm0 = /\(line (\d+) column (\d+)\)/.exec(msg);
      reason = lm0 ? '' : msg.replace(/\s*in JSON at position.*$/i, '').replace(/^JSON\.parse: /, '');
    } else {
      var located = jsonErrorPosition(text);
      if (located) { idx = located.pos; reason = located.reason; }
    }
    if (idx < 0) return 'Invalid JSON: ' + msg + '. Fix the syntax and scan again.';
    idx = Math.max(0, Math.min(idx, Math.max(text.length - 1, 0)));
    var before = text.slice(0, idx).split(/\r?\n/);
    var line = before.length;
    var col = before[before.length - 1].length + 1;
    var srcLine = String(text.split(/\r?\n/)[line - 1] || '').trim();
    if (srcLine.length > 70) srcLine = srcLine.slice(0, 67) + '…';
    return 'Invalid JSON at line ' + line + ', column ' + col + (reason ? ' — ' + reason : '') +
      (srcLine ? ' · near: ' + srcLine : '') + '. Fix the syntax (commas, quotes, braces) and scan again.';
  }

  /* Walk the (already valid) JSON text once to map each value pointer to its 1-based line. */
  function buildPositions(text) {
    var n = text.length, i = 0, pos = {};
    var starts = [0], k;
    for (k = 0; k < n; k++) if (text.charCodeAt(k) === 10) starts.push(k + 1);

    function lineAt(idx) {
      var lo = 0, hi = starts.length - 1;
      while (lo < hi) {
        var mid = (lo + hi + 1) >> 1;
        if (starts[mid] <= idx) lo = mid; else hi = mid - 1;
      }
      return lo + 1;
    }
    function ws() {
      while (i < n) {
        var c = text.charCodeAt(i);
        if (c === 32 || c === 9 || c === 10 || c === 13) i++; else break;
      }
    }
    function readStr() {
      i++;
      while (i < n) {
        var ch = text[i];
        if (ch === '\\') { i += 2; continue; }
        if (ch === '"') { i++; break; }
        i++;
      }
    }
    function readKey() {
      var s = i; readStr();
      try { return JSON.parse(text.slice(s, i)); } catch (e) { return text.slice(s + 1, i - 1); }
    }
    function val(pointer) {
      ws();
      pos[pointer] = lineAt(i);
      var c = text[i];
      if (c === '{') {
        i++; ws();
        if (text[i] === '}') { i++; return; }
        while (i < n) {
          ws();
          if (text[i] !== '"') return;
          var key = readKey();
          ws();
          if (text[i] !== ':') return;
          i++;
          val(pointer + '/' + escPtr(key));
          ws();
          if (text[i] === ',') { i++; continue; }
          if (text[i] === '}') i++;
          return;
        }
        return;
      }
      if (c === '[') {
        i++; ws();
        if (text[i] === ']') { i++; return; }
        var idx = 0;
        while (i < n) {
          val(pointer + '/' + idx);
          idx++; ws();
          if (text[i] === ',') { i++; continue; }
          if (text[i] === ']') i++;
          return;
        }
        return;
      }
      if (c === '"') { readStr(); return; }
      while (i < n && !/[\s,\]}]/.test(text[i])) i++;
    }
    try { val(''); } catch (e) { /* line map is best effort */ }
    return pos;
  }

  /* ------------------------------------------------------------------ */
  /* Config shape                                                         */
  /* ------------------------------------------------------------------ */

  function looksLikeServer(v) {
    return isObj(v) && ('command' in v || 'args' in v || 'url' in v || 'serverUrl' in v || 'type' in v || 'transport' in v);
  }

  function findServers(root) {
    var list = [];
    function fromMap(map, basePath) {
      if (!isObj(map)) return;
      Object.keys(map).forEach(function (name) {
        var cfg = map[name];
        if (!isObj(cfg)) return;
        list.push({ name: name, cfg: cfg, basePath: basePath.concat(name) });
      });
    }
    if (isObj(root)) {
      var found = false;
      if (isObj(root.mcpServers)) { fromMap(root.mcpServers, ['mcpServers']); found = true; }
      if (isObj(root.servers)) { fromMap(root.servers, ['servers']); found = true; }
      if (!found) {
        var keys = Object.keys(root);
        if (keys.length && keys.every(function (k) { return looksLikeServer(root[k]); })) fromMap(root, []);
      }
    } else if (Array.isArray(root)) {
      root.forEach(function (cfg, idx) {
        if (!isObj(cfg)) return;
        var name = typeof cfg.name === 'string' && cfg.name ? cfg.name : 'server[' + idx + ']';
        list.push({ name: name, cfg: cfg, basePath: [idx] });
      });
    }
    return list;
  }

  function serverForPath(servers, parts) {
    var best = null;
    for (var i = 0; i < servers.length; i++) {
      var bp = servers[i].basePath;
      if (parts.length < bp.length) continue;
      var ok = true;
      for (var j = 0; j < bp.length; j++) if (String(parts[j]) !== String(bp[j])) { ok = false; break; }
      if (ok && (!best || bp.length > best.basePath.length)) best = servers[i];
    }
    return best;
  }

  function isDisabled(cfg) { return cfg && (cfg.disabled === true || cfg.enabled === false); }

  function forEachLeaf(node, parts, cb) {
    if (Array.isArray(node)) {
      for (var i = 0; i < node.length; i++) forEachLeaf(node[i], parts.concat(i), cb);
    } else if (isObj(node)) {
      var ks = Object.keys(node);
      for (var j = 0; j < ks.length; j++) forEachLeaf(node[ks[j]], parts.concat(ks[j]), cb);
    } else if (node !== null && node !== undefined) {
      cb(node, parts);
    }
  }

  /* ------------------------------------------------------------------ */
  /* Secret detection                                                     */
  /* ------------------------------------------------------------------ */

  var SECRET_PATTERNS = [
    { id: 'private-key', label: 'private key block', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
    { id: 'anthropic', label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{16,}/g },
    { id: 'stripe', label: 'Stripe secret key', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}/g },
    { id: 'openai', label: 'OpenAI-style secret key (sk-…)', re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}/g },
    { id: 'github', label: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
    { id: 'slack', label: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
    { id: 'aws', label: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
    { id: 'google', label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{30,}\b/g },
    { id: 'npm', label: 'npm token', re: /\bnpm_[A-Za-z0-9]{20,}\b/g },
    { id: 'jwt', label: 'JSON Web Token', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g },
    { id: 'bearer', label: 'Bearer token', re: /\bBearer\s+[A-Za-z0-9._~+\/-]{16,}=*/g },
    { id: 'basic', label: 'Basic auth header', re: /\bBasic\s+[A-Za-z0-9+\/]{16,}=*/g },
    { id: 'url-cred', label: 'password in connection string', re: /:\/\/[^\s:@\/]+:([^\s@\/]{6,})@/g, group: 1 }
  ];

  var PLACEHOLDER_RE = /(your[_-]?|placeholder|example|changeme|change[_-]?me|replace[_-]?me|redacted|dummy|sample|fake|todo|xxxx|<[^>]{1,40}>|\$\{|\$[A-Za-z_][A-Za-z0-9_]*|%\(|%[A-Z_][A-Z0-9_]*%|\{\{|\.\.\.|…|^(none|null|n\/a|-+)$)/i;

  var SECRET_KEY_RE = /(api_?key|apikey|secret|token|passw(or)?d|pwd|private_?key|access_?key|credential|auth_?key)/i;
  var KEY_EXCLUDE_RE = /^(token_?(type|url|env|name|header|ttl|expiry)|api_?key_?(header|env|name|file|ref)|secret_?(name|ref|key_ref|file)|password_?(policy|field|file)|credential_?(type|provider))$/i;

  function isSecretKeyName(key) {
    var k = String(key || '').replace(/([a-z0-9])([A-Z])/g, '$1_$2');
    if (!SECRET_KEY_RE.test(k)) return false;
    if (KEY_EXCLUDE_RE.test(k)) return false;
    return true;
  }

  function isPlaceholder(v) { return PLACEHOLDER_RE.test(String(v).trim()); }

  function looksLikeSecretValue(v) {
    if (typeof v !== 'string') return false;
    var t = v.trim();
    if (t.length < 8 || t.length > 512) return false;
    if (isPlaceholder(t)) return false;
    if (/^(true|false|null|none|-?\d+(\.\d+)?)$/i.test(t)) return false;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) return false;
    if (/[\s]/.test(t) && !/^(Bearer|Basic)\s/i.test(t)) return false;
    return true;
  }

  function envNameFromFlag(flag) {
    return String(flag || '').replace(/^-+/, '').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase();
  }

  function guessEnvName(patternId, loc, keyName, prevFlag) {
    if (loc === 'env' && keyName) return String(keyName).replace(/[^A-Za-z0-9_]+/g, '_').toUpperCase();
    if (prevFlag && /^--?[A-Za-z]/.test(prevFlag)) {
      var n = envNameFromFlag(prevFlag);
      if (n) return n;
    }
    switch (patternId) {
      case 'anthropic': return 'ANTHROPIC_API_KEY';
      case 'openai': return 'OPENAI_API_KEY';
      case 'github': return 'GITHUB_TOKEN';
      case 'slack': return 'SLACK_TOKEN';
      case 'aws': return 'AWS_ACCESS_KEY_ID';
      case 'google': return 'GOOGLE_API_KEY';
      case 'npm': return 'NPM_TOKEN';
      case 'stripe': return 'STRIPE_SECRET_KEY';
      case 'jwt': return 'API_TOKEN';
      case 'bearer': return 'API_BEARER_TOKEN';
      case 'basic': return 'AUTH_BASIC';
      case 'url-cred': return 'DB_PASSWORD';
      case 'private-key': return 'PRIVATE_KEY';
      default: return 'SECRET_VALUE';
    }
  }

  /* ------------------------------------------------------------------ */
  /* Runner detection (npx / uvx / pipx / docker run …)                   */
  /* ------------------------------------------------------------------ */

  var SHELL_RE = /^(sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh)(\.exe)?$/i;

  function serverArgv(cfg) {
    var cmdTokens = typeof cfg.command === 'string' ? splitArgs(cfg.command)
      : Array.isArray(cfg.command) ? cfg.command.map(String) : [];
    var argsArr = Array.isArray(cfg.args) ? cfg.args.map(String)
      : typeof cfg.args === 'string' ? splitArgs(cfg.args) : [];
    var argv = cmdTokens.concat(argsArr);
    if (argv.length >= 3 && SHELL_RE.test(basename(argv[0])) && /^(\/c|-c|-command)$/i.test(argv[1])) {
      argv = argv.slice(0, 2).concat(splitArgs(argv[2])).concat(argv.slice(3));
    }
    return argv;
  }

  function isLocalSpec(spec) {
    return !spec || spec.charAt(0) === '.' || spec.charAt(0) === '/' || /^[A-Za-z]:[\\/]/.test(spec) || /^file:/i.test(spec) || spec.charAt(0) === '~';
  }

  function npmPinned(spec) {
    if (isLocalSpec(spec)) return true;
    if (/^(https?|git\+https?|git|ssh):/i.test(spec)) return /#([0-9a-f]{7,40}|v?\d+\.\d+\.\d+)/i.test(spec);
    if (/^(github|gitlab|bitbucket):/i.test(spec)) return /#[0-9a-f]{7,40}$/i.test(spec) || /#v?\d+\.\d+\.\d+$/.test(spec);
    var v = null;
    if (spec.charAt(0) === '@') {
      var slash = spec.indexOf('/', 1);
      if (slash === -1) return false;
      var at = spec.indexOf('@', slash + 1);
      v = at > -1 ? spec.slice(at + 1) : null;
    } else {
      var at2 = spec.indexOf('@');
      v = at2 > -1 ? spec.slice(at2 + 1) : null;
    }
    if (!v) return false;
    return /^[\^~]?v?\d+(\.\d+)?(\.\d+)?/.test(v) || /^[<>]=?\s*\d/.test(v) || /^x\b/.test(v);
  }

  function pinNpmSpec(spec) {
    if (/^(https?|git\+https?|git|ssh|github|gitlab|bitbucket):/i.test(spec)) {
      return String(spec).replace(/#.*$/, '') + '#<commit-sha>';
    }
    if (spec.charAt(0) === '@') {
      var slash = spec.indexOf('/', 1);
      var at = spec.indexOf('@', slash + 1);
      var name = at > -1 ? spec.slice(0, at) : spec;
      return name + '@1.2.3';
    }
    var at2 = spec.indexOf('@');
    return (at2 > -1 ? spec.slice(0, at2) : spec) + '@1.2.3';
  }

  function pipPinned(spec) {
    if (isLocalSpec(spec)) return true;
    if (/(^|\s)@\s*(https?|git|file):/i.test(spec)) return /@\s*git\+(https?|ssh):[^#]*#[0-9a-f]{7,40}/i.test(spec);
    if (/==\s*v?\d/.test(spec)) return true;
    if (/@\s*v?\d+\.\d+/.test(spec)) return true;
    return false;
  }

  function pinPipSpec(spec) {
    var name = String(spec).replace(/==.*$/, '').replace(/\[[^\]]*\]/g, '').replace(/@.*$/, '').trim();
    return name + '==1.2.3';
  }

  var NPM_VALUE_FLAGS = { '-p': 1, '--package': 1, '-c': 1, '--call': 1, '--registry': 1, '--cache': 1, '--userconfig': 1, '--node-options': 1, '--shell': 1, '--prefix': 1, '-w': 1, '--workspace': 1, '--loglevel': 1 };
  var UV_VALUE_FLAGS = { '--from': 1, '--with': 1, '--python': 1, '-p': 1, '--index-url': 1, '--extra-index-url': 1, '--index': 1, '--with-editable': 1, '--constraints': 1, '--overrides': 1, '--directory': 1, '--project': 1, '--cache-dir': 1 };
  var PIPX_VALUE_FLAGS = { '--spec': 1, '--python': 1, '--index-url': 1, '--pip-args': 1 };
  var DOCKER_VALUE_FLAGS = {
    '-p': 1, '--publish': 1, '-v': 1, '--volume': 1, '-e': 1, '--env': 1, '--env-file': 1, '--name': 1,
    '--network': 1, '--net': 1, '--mount': 1, '--label': 1, '-l': 1, '--add-host': 1, '--restart': 1,
    '--user': 1, '-u': 1, '--workdir': 1, '-w': 1, '--entrypoint': 1, '--cap-add': 1, '--cap-drop': 1,
    '--memory': 1, '-m': 1, '--cpus': 1, '--device': 1, '--hostname': 1, '-h': 1, '--log-driver': 1,
    '--log-opt': 1, '--platform': 1, '--pull': 1, '--security-opt': 1, '--tmpfs': 1, '--ulimit': 1,
    '--pid': 1, '--ipc': 1, '--attach': 1, '-a': 1, '--expose': 1, '--link': 1, '--dns': 1,
    '--dns-search': 1, '--dns-option': 1, '--gpus': 1, '--health-cmd': 1, '--pids-limit': 1, '--shm-size': 1,
    '--stop-signal': 1, '--stop-timeout': 1, '--runtime': 1, '--cidfile': 1, '--group-add': 1
  };

  function dockerImagePinned(image) {
    if (/@sha256:[0-9a-f]{32,}/i.test(image)) return true;
    var lastSlash = image.lastIndexOf('/');
    var colon = image.lastIndexOf(':');
    if (colon <= lastSlash) return false;
    var tag = image.slice(colon + 1);
    if (!tag || tag.toLowerCase() === 'latest') return false;
    return true;
  }

  function pinDockerImage(image) {
    var lastSlash = image.lastIndexOf('/');
    var colon = image.lastIndexOf(':');
    if (colon > lastSlash) return image.slice(0, colon) + ':1.2.3';
    return image + ':1.2.3';
  }

  /* ------------------------------------------------------------------ */
  /* Path classification                                                  */
  /* ------------------------------------------------------------------ */

  var SENSITIVE_PATHS = [
    { re: /(^|\/)\.ssh(\/|$)/, label: 'SSH keys' },
    { re: /(^|\/)\.aws(\/|$)/, label: 'AWS credentials' },
    { re: /(^|\/)\.gnupg(\/|$)/, label: 'GPG keys' },
    { re: /(^|\/)\.kube(\/|$)/, label: 'Kubernetes credentials' },
    { re: /(^|\/)\.docker\/config\.json$/, label: 'Docker registry credentials' },
    { re: /(^|\/)\.config\/gcloud(\/|$)/, label: 'Google Cloud credentials' },
    { re: /(^|\/)\.config\/gh(\/|$)/, label: 'GitHub CLI credentials' },
    { re: /(^|\/)\.azure(\/|$)/, label: 'Azure credentials' },
    { re: /(^|\/)\.npmrc$/, label: 'npm tokens' },
    { re: /(^|\/)\.netrc$/, label: 'netrc credentials' },
    { re: /(^|\/)\.git-credentials$/, label: 'git credentials' },
    { re: /(^|\/)id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$/, label: 'private SSH key file' },
    { re: /\/var\/run\/docker\.sock$/, label: 'Docker daemon socket' },
    { re: /^\/etc\/(shadow|gshadow|sudoers)$/, label: 'system auth files' }
  ];

  function classifyPath(raw) {
    var p = String(raw == null ? '' : raw).trim().replace(/^["']|["']$/g, '');
    if (!p || p.length > 240) return null;
    var q = p.replace(/\\/g, '/');
    while (q.length > 1 && q.charAt(q.length - 1) === '/') q = q.slice(0, -1);
    var ql = q.toLowerCase();
    for (var i = 0; i < SENSITIVE_PATHS.length; i++) {
      if (SENSITIVE_PATHS[i].re.test(ql)) return { kind: 'sensitive', severity: 'critical', label: SENSITIVE_PATHS[i].label, path: q };
    }
    if (ql === '/') return { kind: 'broad', severity: 'high', label: 'the whole filesystem root (/)', path: q };
    if (ql === '~' || ql === '$home' || ql === '${home}' || ql === '%userprofile%' || ql === '%homepath%' || ql === 'c:' || ql === 'c:/') {
      return { kind: 'broad', severity: 'high', label: 'your entire home directory or drive (' + q + ')', path: q };
    }
    if (/^\/(users|home|root)$/.test(ql)) return { kind: 'broad', severity: 'high', label: 'a parent of every user home directory (' + q + ')', path: q };
    if (/^\/(etc|var|usr|opt|bin|sbin|proc|sys|dev|boot|lib|lib64|srv|mnt|media)$/.test(ql)) {
      return { kind: 'broad', severity: 'high', label: 'a system directory (' + q + ')', path: q };
    }
    if (/^\/?c:\/(windows|users|program files|program files \(x86\)|programdata)$/.test(ql)) {
      return { kind: 'broad', severity: 'high', label: 'a Windows system directory (' + q + ')', path: q };
    }
    if (/^\/(users|home)\/[^\/]+$/.test(ql)) return { kind: 'broad', severity: 'high', label: 'a full user home directory (' + q + ')', path: q };
    if (/^[a-z]:\/users\/[^\/]+$/i.test(q)) return { kind: 'broad', severity: 'high', label: 'a full Windows user profile (' + q + ')', path: q };
    return null;
  }

  function pathCandidatesFromArg(s) {
    var out = [];
    if (typeof s !== 'string') return out;
    var t = s.trim();
    if (!t) return out;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) return out;
    if (/^--?[A-Za-z]/.test(t)) {
      var eq = t.indexOf('=');
      if (eq === -1) return out;
      t = t.slice(eq + 1);
    }
    if (/source=/i.test(t)) {
      var mm = /(?:^|,)source=([^,]+)/i.exec(t);
      if (mm) out.push(mm[1]);
      return out;
    }
    if (/^[A-Za-z]:[\\/]/.test(t)) { out.push(t); return out; }
    if (t.indexOf(':') > -1 && (t.indexOf('/') > -1 || t.indexOf('\\') > -1)) {
      var segs = t.split(':');
      for (var i = 0; i < segs.length; i++) {
        var seg = segs[i];
        if (seg && /^([~\/.$%]|[A-Za-z]:[\\/])/.test(seg)) out.push(seg);
      }
      return out;
    }
    if (/^([~\/.$%]|[A-Za-z]:[\\/])/.test(t)) out.push(t);
    return out;
  }

  /* ------------------------------------------------------------------ */
  /* Snippet helpers                                                      */
  /* ------------------------------------------------------------------ */

  function snippet(obj) { return JSON.stringify(obj, null, 2); }

  function patchArgsInServer(cfg, idx, patcher) {
    if (!Array.isArray(cfg.args)) return null;
    var args = cfg.args.map(function (x) { return typeof x === 'string' ? x : x; });
    patcher(args, idx);
    return { args: args };
  }

  function patchSpecInServer(cfg, spec, pinned) {
    var esc = escRe(spec);
    var re = new RegExp('(^|[\\s"\'])(' + esc + ')(?=$|[\\s"\'])');
    if (Array.isArray(cfg.args)) {
      for (var i = 0; i < cfg.args.length; i++) {
        var it = cfg.args[i];
        if (typeof it !== 'string') continue;
        if (it === spec) {
          var a = cfg.args.slice(); a[i] = pinned;
          return snippet({ args: a });
        }
        if (re.test(it)) {
          var b = cfg.args.slice();
          b[i] = it.replace(re, function (_m, p1) { return p1 + pinned; });
          return snippet({ args: b });
        }
      }
    }
    if (typeof cfg.args === 'string') {
      var reS = new RegExp('(^|[\\s"\'])(' + esc + ')(?=$|[\\s"\'])');
      if (reS.test(cfg.args)) return snippet({ args: cfg.args.replace(reS, function (_m, p1) { return p1 + pinned; }) });
    }
    if (typeof cfg.command === 'string' && cfg.command.indexOf(spec) > -1) {
      return snippet({ command: cfg.command.split(spec).join(pinned) });
    }
    if (Array.isArray(cfg.command)) {
      for (var j = 0; j < cfg.command.length; j++) {
        if (String(cfg.command[j]) === spec) {
          var c = cfg.command.slice(); c[j] = pinned;
          return snippet({ command: c });
        }
      }
    }
    return null;
  }

  function removeTokenFromServer(cfg, token) {
    var esc = escRe(token);
    var re = new RegExp('(^|[\\s"\'])(' + esc + ')(?=$|[\\s"\'])', 'i');
    if (Array.isArray(cfg.args)) {
      for (var i = 0; i < cfg.args.length; i++) {
        var it = cfg.args[i];
        if (typeof it !== 'string') continue;
        if (it.toLowerCase() === token.toLowerCase()) {
          var a = cfg.args.slice(); a.splice(i, 1);
          return snippet({ args: a });
        }
        if (re.test(it)) {
          var b = cfg.args.slice();
          b[i] = it.replace(re, function (_m, p1) { return p1; }).replace(/\s{2,}/g, ' ').trim();
          return snippet({ args: b });
        }
      }
    }
    if (typeof cfg.args === 'string' && re.test(cfg.args)) {
      return snippet({ args: cfg.args.replace(re, function (_m, p1) { return p1; }).replace(/\s{2,}/g, ' ').trim() });
    }
    if (typeof cfg.command === 'string' && re.test(cfg.command)) {
      return snippet({ command: cfg.command.replace(re, function (_m, p1) { return p1; }).replace(/\s{2,}/g, ' ').trim() });
    }
    return null;
  }

  /* ------------------------------------------------------------------ */
  /* The analyzer                                                         */
  /* ------------------------------------------------------------------ */

  function analyze(input) {
    var text = normalizeSource(input);
    if (!text.trim()) return { ok: false, error: 'Paste a JSON config (mcp.json or claude_desktop_config.json) first.' };

    var root, cleaned = text, lenient = false;
    try { root = JSON.parse(text); }
    catch (e1) {
      try { cleaned = stripJsonc(text); root = JSON.parse(cleaned); lenient = true; }
      catch (e2) { return { ok: false, error: describeJsonError(e2, cleaned) }; }
    }    if (!isObj(root) && !Array.isArray(root)) {
      return { ok: false, error: 'The JSON root must be an object like {"mcpServers": { ... }} — got a single value.' };
    }

    var positions = buildPositions(cleaned);
    var servers = findServers(root);
    var enabledServers = servers.filter(function (s) { return !isDisabled(s.cfg); });
    var findings = [];
    var serial = 0;

    function lineOf(parts) {
      for (var len = parts.length; len >= 0; len--) {
        var p = ptr(parts.slice(0, len));
        if (positions[p]) return positions[p];
      }
      return 1;
    }

    /* Every raw secret discovered is kept here so later findings (fixes for other
     * rules can echo the original args array) are scrubbed before leaving analyze(). */
    var secretRaws = [];
    function scrub(s) {
      if (typeof s !== 'string' || !s || !secretRaws.length) return s;
      var out = s;
      for (var i = 0; i < secretRaws.length; i++) {
        var raw = secretRaws[i];
        if (raw && out.indexOf(raw) > -1) out = out.split(raw).join('<redacted-secret>');
      }
      return out;
    }

    function add(f) {
      serial++;
      f.id = 'f' + serial;
      f.severity = f.severity || 'medium';
      if (!f.line) f.line = lineOf(f.parts || []);
      f.severityLabel = SEVERITY_LABEL[f.severity];
      if (!f.alsoLines) f.alsoLines = [];
      ['title', 'evidence', 'detail', 'fix', 'fixNote'].forEach(function (k) { if (f[k]) f[k] = scrub(f[k]); });
      findings.push(f);
      return f;
    }

    /* ---------- 1. secrets ---------- */

    var secretByKey = {};

    function secretLocation(rel) {
      if (rel[0] === 'env') return 'env';
      if (rel[0] === 'args' || rel[0] === 'command') return 'args';
      if (rel[0] === 'headers' || rel.indexOf('headers') > -1) return 'headers';
      if (rel[0] === 'url' || rel[0] === 'serverUrl' || rel[0] === 'endpoint' || rel[0] === 'baseUrl') return 'url';
      return 'value';
    }

    function addSecretHit(raw, label, patternId, sv, parts, keyName, value, hitStart) {
      if (raw && secretRaws.indexOf(raw) === -1) secretRaws.push(raw);
      var rel = sv ? parts.slice(sv.basePath.length) : parts;
      var loc = secretLocation(rel);
      var groupKey = (sv ? ptr(sv.basePath) : 'root') + '|' + raw;
      if (secretByKey[groupKey]) {
        var ln = lineOf(parts);
        if (secretByKey[groupKey].alsoLines.indexOf(ln) === -1) secretByKey[groupKey].alsoLines.push(ln);
        return;
      }

      var masked = maskSecret(raw);
      var pathText = ptr(parts);
      var cfg = sv ? sv.cfg : null;
      var detail = '';
      if (loc === 'env') {
        detail = 'A live credential is stored as a literal in the "env" block of this config. Configs get pasted into issues and chats, synced to cloud backup and copied between machines — and the agent process, plus any MCP server it launches, can read it. Stored value (masked): ' + masked + '.';
      } else if (loc === 'args') {
        detail = 'The credential is passed as a command-line argument / inline in a connection string instead of being injected through env or a secret store. Command lines are visible to other processes (ps, /proc), shell history and crash logs. Stored value (masked): ' + masked + '.';
      } else if (loc === 'headers') {
        detail = 'A literal credential sits in an HTTP header in the config. Anyone who reads the config (or a backup of it) gets the token, and over http:// it would also travel in cleartext. Stored value (masked): ' + masked + '.';
      } else if (loc === 'url') {
        detail = 'Credentials are embedded in the URL itself. URLs are logged by proxies, servers and browser/runtime traces. Stored value (masked): ' + masked + '.';
      } else {
        detail = 'A live credential appears as a literal value in this config. Stored value (masked): ' + masked + '.';
      }

      var envKey = guessEnvName(patternId, loc, keyName, (function () {
        if (loc === 'args' && sv && Array.isArray(sv.cfg.args) && rel.length === 2) {
          var ai = Number(rel[1]);
          return ai > 0 ? String(sv.cfg.args[ai - 1]) : '';
        }
        return '';
      }()));
      var ref = '${env:' + envKey + '}';
      var fix = null, fixNote = '';

      if (loc === 'env') {
        var envObj = getAt(root, parts.slice(0, -1));
        fix = snippet({ env: copyEnv(envObj, keyName, ref) });
        fixNote = 'Rotate the exposed secret first (assume it is burned), then reference it from your environment instead of storing it here. Clients differ: VS Code mcp.json expands ${env:NAME} / ${input:NAME}; if your client does not, inject the value at launch or move the config out of sync/backup and chmod 600.';
      } else if (loc === 'args' && sv && Array.isArray(sv.cfg.args) && rel[0] === 'args' && rel.length === 2) {
        var idx = Number(rel[1]);
        var args = sv.cfg.args.slice();
        var cur = String(args[idx]);
        var prev = idx > 0 ? String(args[idx - 1]) : '';
        if (cur === raw && idx > 0 && /^--?[A-Za-z]/.test(prev)) {
          args.splice(idx - 1, 2);
        } else if (/^--?[A-Za-z][\w-]*=/.test(cur) && cur.indexOf(raw) > -1) {
          args.splice(idx, 1);
        } else if (cur.indexOf(raw) > -1) {
          args[idx] = cur.split(raw).join(ref);
        }
        fix = snippet({ args: args, env: copyEnv(sv.cfg.env, envKey, ref) });
        fixNote = 'Delete the literal from the arguments and let the server read it from an environment variable instead. Rotate the exposed secret — it has been visible on the command line and may sit in logs or shell history.';
      } else if (loc === 'headers') {
        var hdrs = shallowClone(getAt(root, parts.slice(0, -1)));
        hdrs[keyName] = String(hdrs[keyName]).split(raw).join(ref);
        fix = snippet({ headers: hdrs });
        fixNote = 'Use an environment reference in the header (supported by clients such as VS Code mcp.json) or inject the header at launch. Rotate the token — it was stored in plain text.';
      } else if (sv && (rel[0] === 'url' || rel[0] === 'serverUrl' || rel[0] === 'endpoint' || rel[0] === 'baseUrl')) {
        var urlVal = String(getAt(root, parts));
        var u = urlVal.split(raw).join(ref);
        fix = snippet({ url: u, env: copyEnv(sv.cfg.env, envKey, ref) });
        fixNote = 'Do not embed credentials in the URL; keep them in a header built from an environment variable. Rotate the password or token.';
      } else if (sv && Array.isArray(sv.cfg.args) && sv.cfg.args.some(function (x) { return String(x).indexOf(raw) > -1; })) {
        var a2 = sv.cfg.args.slice();
        for (var q = 0; q < a2.length; q++) if (String(a2[q]).indexOf(raw) > -1) a2[q] = String(a2[q]).split(raw).join(ref);
        fix = snippet({ args: a2, env: copyEnv(sv.cfg.env, envKey, ref) });
        fixNote = 'Move the secret out of args into an environment variable and rotate it.';
      } else {
        var frag = {};
        frag[keyName || 'value'] = ref;
        fix = snippet(frag);
        fixNote = 'Replace the literal with an environment reference and rotate the exposed secret.';
      }

      var title;
      if (loc === 'env') title = 'Hardcoded ' + label + ' in env (' + keyName + ')';
      else if (loc === 'args') title = 'Secret passed inline in args — ' + label + ' (no env indirection)';
      else if (loc === 'headers') title = 'Hardcoded ' + label + ' in header "' + keyName + '"';
      else if (loc === 'url') title = 'Credentials embedded in URL — ' + label;
      else title = 'Hardcoded ' + label;

      var f = add({
        rule: 'secrets',
        severity: 'critical',
        title: title,
        server: sv ? sv.name : null,
        parts: parts,
        path: pathText,
        evidence: (/^\d+$/.test(keyName) ? 'args[' + keyName + ']' : keyName) + ' = ' + masked,
        detail: detail,
        fix: fix,
        fixNote: fixNote
      });
      secretByKey[groupKey] = f;
    }

    var claimedByLeaf = [];
    forEachLeaf(root, [], function (value, parts) {
      if (typeof value !== 'string' || !value) return;
      var sv = serverForPath(servers, parts);
      var keyName = parts.length ? String(parts[parts.length - 1]) : '';
      var hits = [];
      SECRET_PATTERNS.forEach(function (p) {
        p.re.lastIndex = 0;
        var m;
        while ((m = p.re.exec(value)) !== null) {
          var raw, start, end;
          if (p.group) {
            raw = m[p.group];
            start = m.index + m[0].indexOf(raw);
            end = start + raw.length;
          } else {
            raw = m[0]; start = m.index; end = start + raw.length;
          }
          if (!raw || raw.length < 6) { if (m.index === p.re.lastIndex) p.re.lastIndex++; continue; }
          var overlap = false;
          for (var c = 0; c < hits.length; c++) {
            if (start < hits[c].end && end > hits[c].start) { overlap = true; break; }
          }
          if (!overlap) hits.push({ raw: raw, label: p.label, id: p.id, start: start, end: end });
          if (m.index === p.re.lastIndex) p.re.lastIndex++;
        }
      });
      if (!hits.length && isSecretKeyName(keyName) && looksLikeSecretValue(value)) {
        hits.push({ raw: value.trim(), label: 'credential (key "' + keyName + '")', id: 'generic', start: 0, end: value.length });
      }
      hits.forEach(function (h) { addSecretHit(h.raw, h.label, h.id, sv, parts, keyName, value, h.start); });
    });

    /* Secret-looking values passed to CLI credential flags: --api-key X, --token=X */
    var CRED_FLAG_RE = /^--?(api[-_]?key|apikey|token|secret|password|passwd|pwd|auth[-_]?token|access[-_]?key|client[-_]?secret|bearer|key)$/i;
    servers.forEach(function (sv) {
      if (!Array.isArray(sv.cfg.args)) return;
      for (var i = 0; i < sv.cfg.args.length; i++) {
        var it = sv.cfg.args[i];
        if (typeof it !== 'string') continue;
        var flag = null, val = null, valIdx = i;
        var eqm = /^(--?[A-Za-z][\w-]*)=(.+)$/.exec(it);
        if (eqm && CRED_FLAG_RE.test(eqm[1])) { flag = eqm[1]; val = eqm[2]; }
        else if (CRED_FLAG_RE.test(it) && i + 1 < sv.cfg.args.length && typeof sv.cfg.args[i + 1] === 'string') {
          flag = it; val = sv.cfg.args[i + 1]; valIdx = i + 1;
        }
        if (!flag || !looksLikeSecretValue(val)) continue;
        addSecretHit(String(val).trim(), 'credential passed to ' + flag, 'generic', sv,
          sv.basePath.concat(['args', valIdx]), 'args', val, 0);
      }
    });

    /* ---------- 2. unpinned packages ---------- */

    function detectRunner(sv) {
      var cfg = sv.cfg;
      if (!cfg.command && !cfg.args) return;
      var argv = serverArgv(cfg);
      function report(kind, pkg, pinnedSpec, detail, noun) {
        var fixSnip = patchSpecInServer(cfg, pkg, pinnedSpec);
        var isPipKind = kind === 'uvx' || kind === 'uv tool run' || kind === 'pipx run';
        var fixNote;
        if (kind === 'Docker') {
          fixNote = 'Pin the exact tag you reviewed — or stronger, an immutable digest: image@sha256:<digest> (docker buildx imagetools inspect <image>). A moving tag is a moving target.';
        } else if (isPipKind) {
          fixNote = 'Pin the exact version you reviewed (e.g. `pip index versions ' + pkg.replace(/==.*$/, '') + '`), commit the lock, and upgrade deliberately after reading the diff.';
        } else {
          fixNote = 'Pin the exact version you reviewed (e.g. `npm view ' + pkg.replace(/@[\^~]?[\w.-]+$/, '') + ' version`), commit the lock, and upgrade deliberately after reading the diff.';
        }
        add({
          rule: 'unpinned',
          severity: 'high',
          title: 'Unpinned ' + kind + ' ' + (noun || 'package') + ': ' + pkg,
          server: sv.name,
          parts: sv.basePath.concat(['args']),
          evidence: kind + ' → ' + pkg + (pkg === pinnedSpec ? '' : '  ⇒  ' + pinnedSpec.replace(/1\.2\.3|<commit-sha>/, '<PIN>')),
          detail: detail + ' A release resolved at launch time is not the code you reviewed: a compromised maintainer account, a typosquatted package or a malicious new version runs with your user permissions and every env var you pass this server.',
          fix: fixSnip,
          fixNote: fixNote
        });
      }
      var i = 0;
      while (i < argv.length) {
        var t = argv[i];
        var base = basename(t).toLowerCase().replace(/\.(cmd|exe|bat|ps1)$/i, '');
        if (base === 'sudo' || base === 'exec' || base === 'nohup' || base === 'time' || base === 'command') { i++; continue; }
        if (base === 'env') {
          i++;
          while (i < argv.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[i])) i++;
          continue;
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) { i++; continue; }

        var rest = argv.slice(i + 1);
        var kind = null, specs = [];
        var k, tok;

        if (base === 'npx' || base === 'bunx' || base === 'pnpx') {
          kind = base;
          var pkgsFromP = [];
          for (k = 0; k < rest.length; k++) {
            tok = rest[k];
            if (tok === '--') break;
            if (tok.charAt(0) === '-') {
              if (NPM_VALUE_FLAGS[tok]) { if (tok === '-p' || tok === '--package') pkgsFromP.push(rest[k + 1]); k++; }
              else if (/^--(package|call)=/.test(tok)) { /* value inline */ }
              continue;
            }
            specs.push(tok);
            break;
          }
          if (pkgsFromP.length) specs = pkgsFromP.filter(Boolean);
        } else if (base === 'pnpm' && rest[0] === 'dlx') { kind = 'pnpm dlx'; specs = firstPositional(rest.slice(1), NPM_VALUE_FLAGS); }
        else if (base === 'yarn' && rest[0] === 'dlx') { kind = 'yarn dlx'; specs = firstPositional(rest.slice(1), NPM_VALUE_FLAGS); }
        else if (base === 'npm' && (rest[0] === 'exec' || rest[0] === 'x')) { kind = 'npm exec'; specs = firstPositional(rest.slice(1), NPM_VALUE_FLAGS); }
        else if (base === 'uvx') { kind = 'uvx'; specs = uvSpecs(rest); }
        else if (base === 'uv' && rest[0] === 'tool' && rest[1] === 'run') { kind = 'uv tool run'; specs = uvSpecs(rest.slice(2)); }
        else if (base === 'pipx' && rest[0] === 'run') { kind = 'pipx run'; specs = pipxSpecs(rest.slice(1)); }
        else if ((base === 'docker' || base === 'podman' || base === 'nerdctl') && (rest[0] === 'run' || rest[0] === 'create')) {
          var img = dockerImage(rest.slice(1));
          if (img && !dockerImagePinned(img)) {
            report('Docker', img, pinDockerImage(img), 'The image "' + img + '" has no immutable tag: docker pulls "' + img.replace(/:latest$/, '') + ':latest" at every start (or a new build whenever the tag moves).', 'image');
          }
          i++; continue;
        }

        if (kind && specs.length) {
          specs.forEach(function (spec) {
            if (!spec) return;
            var isPip = kind === 'uvx' || kind === 'uv tool run' || kind === 'pipx run';
            var pinned = isPip ? pipPinned(spec) : npmPinned(spec);
            if (pinned) return;
            var pinnedSpec = isPip ? pinPipSpec(spec) : pinNpmSpec(spec);
            var why = /@latest$/i.test(spec) || /:latest$/i.test(spec)
              ? 'This server is pinned to "@latest" — it resolves to a fresh download on every start.'
              : 'No version pin: ' + kind + ' resolves "' + spec + '" to the newest matching release every time the server starts.';
            report(kind, spec, pinnedSpec, why);
          });
        }
        i++;
      }
    }

    function firstPositional(rest, valueFlags) {
      for (var k = 0; k < rest.length; k++) {
        var tok = rest[k];
        if (tok === '--') { if (rest[k + 1]) return [rest[k + 1]]; return []; }
        if (tok.charAt(0) === '-') {
          if (valueFlags[tok]) k++;
          else if (tok === '-p' || tok === '--package') { if (rest[k + 1]) return [rest[k + 1]]; k++; }
          continue;
        }
        return [tok];
      }
      return [];
    }

    function uvSpecs(rest) {
      var specs = [], first = null;
      for (var k = 0; k < rest.length; k++) {
        var tok = rest[k];
        if (tok === '--') { if (!first && rest[k + 1]) first = rest[k + 1]; break; }
        if (tok.charAt(0) === '-') {
          if (UV_VALUE_FLAGS[tok]) {
            var val = rest[k + 1];
            if (tok === '--from' || tok === '--with') { if (val) specs.push(val); }
            k++;
          } else if (/^--(from|with)=(.+)$/.test(tok)) {
            specs.push(tok.replace(/^--(from|with)=/, ''));
          }
          continue;
        }
        if (!first) first = tok;
        break;
      }
      if (first) specs.unshift(first);
      return specs;
    }

    function pipxSpecs(rest) {
      var specs = [], first = null;
      for (var k = 0; k < rest.length; k++) {
        var tok = rest[k];
        if (tok.charAt(0) === '-') {
          if (PIPX_VALUE_FLAGS[tok]) {
            if (tok === '--spec' && rest[k + 1]) specs.push(rest[k + 1]);
            k++;
          } else if (/^--spec=(.+)$/.test(tok)) specs.push(tok.replace(/^--spec=/, ''));
          continue;
        }
        if (!first) first = tok;
        break;
      }
      if (first) specs.unshift(first);
      return specs;
    }

    function dockerImage(rest) {
      for (var k = 0; k < rest.length; k++) {
        var tok = rest[k];
        if (tok === '--') { return rest[k + 1] || null; }
        if (tok.charAt(0) === '-') {
          if (tok.indexOf('=') > -1) continue;
          if (DOCKER_VALUE_FLAGS[tok]) k++;
          continue;
        }
        return tok;
      }
      return null;
    }

    servers.forEach(function (sv) { detectRunner(sv); });

    /* ---------- 3. plaintext transport ---------- */

    var URL_RE = /\b(https?|wss?):\/\/[^\s"'`<>\\)]+/gi;
    function extractHost(url) {
      var rest = url.replace(/^[a-z]+:\/\//i, '');
      var at = rest.lastIndexOf('@');
      if (at > -1) rest = rest.slice(at + 1);
      var end = rest.search(/[\/?#]/);
      if (end > -1) rest = rest.slice(0, end);
      if (rest.charAt(0) === '[') return rest.slice(0, rest.indexOf(']') + 1).toLowerCase();
      return rest.replace(/:\d+$/, '').toLowerCase();
    }
    function isLocalHost(h) {
      return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1' || h === '0.0.0.0' ||
        h === 'host.docker.internal' || /\.localhost$/.test(h) || /^127\./.test(h);
    }
    function isPrivateHost(h) {
      return /^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^169\.254\./.test(h);
    }

    forEachLeaf(root, [], function (value, parts) {
      if (typeof value !== 'string' || value.indexOf('://') === -1) return;
      var sv = serverForPath(servers, parts);
      var keyName = parts.length ? String(parts[parts.length - 1]) : '';
      var rel = sv ? parts.slice(sv.basePath.length) : parts;
      var m;
      URL_RE.lastIndex = 0;
      while ((m = URL_RE.exec(value)) !== null) {
        var scheme = m[1].toLowerCase();
        if (scheme === 'https' || scheme === 'wss') continue;
        var urlStr = m[0];
        var host = extractHost(urlStr);
        if (!host || isLocalHost(host)) continue;
        var priv = isPrivateHost(host);
        var httpsUrl = urlStr.replace(/^[a-z]+:\/\//i, scheme === 'ws' ? 'wss://' : 'https://');
        var fixSnip = null;
        if (sv && Array.isArray(sv.cfg.args) && rel[0] === 'args' && rel.length === 2) {
          var ai = Number(rel[1]);
          var aa = sv.cfg.args.slice();
          aa[ai] = String(aa[ai]).split(urlStr).join(httpsUrl);
          fixSnip = snippet({ args: aa });
        } else if (sv) {
          var frag = {}; frag[keyName] = value.split(urlStr).join(httpsUrl);
          fixSnip = snippet(frag);
        } else {
          var fr2 = {}; fr2[keyName || 'url'] = value.split(urlStr).join(httpsUrl);
          fixSnip = snippet(fr2);
        }
        add({
          rule: 'insecure-transport',
          severity: priv ? 'medium' : 'high',
          title: 'Plaintext ' + scheme + ':// endpoint: ' + host,
          server: sv ? sv.name : null,
          parts: parts,
          evidence: urlStr.replace(/:\/\/[^@/]*@/, '://***@'),
          detail: (priv
            ? 'This endpoint is on a private network address (' + host + ') but still uses plaintext ' + scheme + '://. Anyone on the same network or VPN segment can read and rewrite tool calls.'
            : 'This remote MCP endpoint uses plaintext ' + scheme + '://. Every tool call, its results and any Authorization header or token travel in cleartext — a network attacker can read them or inject responses (the same class of bug as the December 2026 MCP SSRF/DNS-rebinding CVEs).') +
            ' Use TLS end to end; localhost endpoints are exempt from this check.',
          fix: fixSnip,
          fixNote: 'Terminate TLS with a valid certificate (or a local reverse proxy with mTLS) and update the URL. If the server is only reachable over the network, tunnel it (SSH/VPN) rather than downgrading to http.'
        });
      }
    });

    /* ---------- 4. broad filesystem paths ---------- */

    function pathFindingsForServer(sv) {
      var cfg = sv.cfg;
      var seen = {};
      function handlePath(rawPath, parts, rawItem, argIdx, container) {
        var c = classifyPath(rawPath);
        if (!c) return;
        var dedupe = sv.basePath.join('/') + '|' + c.path.toLowerCase();
        if (seen[dedupe]) return;
        seen[dedupe] = true;

        var fixSnip = null, fixNote = '';
        var placeholder = '~/projects/<your-project>';
        if (container === 'args' && Array.isArray(cfg.args) && argIdx != null) {
          var args = cfg.args.slice();
          var item = String(args[argIdx]);
          var prev = argIdx > 0 ? String(args[argIdx - 1]) : '';
          var prevIsFlag = /^--?[A-Za-z]/.test(prev);
          var prevIsVolFlag = /^(-v|--volume|--mount)$/.test(prev);
          var selfMount = /^--(volume|mount)=/.test(item);
          if (c.kind === 'sensitive') {
            if (prevIsVolFlag) {
              args.splice(argIdx - 1, 2);
            } else if (prevIsFlag) {
              // keep the flag, neutralise its value (the flag needs some value)
              args[argIdx] = placeholder;
            } else if (selfMount) {
              args.splice(argIdx, 1);
            } else if (item === rawPath) {
              args.splice(argIdx, 1);
            } else {
              args[argIdx] = item.split(rawPath).join(placeholder);
            }
          } else {
            // broad path: narrow it in place
            if (item === rawPath) {
              args[argIdx] = placeholder;
            } else {
              args[argIdx] = item.split(rawPath).join(placeholder);
            }
          }
          fixSnip = snippet({ args: args });
          fixNote = 'Scope the server to the narrowest directory it actually needs (for example one project folder). A filesystem server rooted at / (or ~, /Users, C:\\) lets a prompt-injected tool call read ~/.ssh, ~/.aws, browser profiles and every document on the machine.';
        } else if (container === 'roots' && Array.isArray(cfg.roots)) {
          var roots = cfg.roots.slice();
          roots = roots.map(function (r) { return String(r) === rawPath ? placeholder : r; });
          fixSnip = snippet({ roots: roots });
          fixNote = 'List only the project folders this server should reach.';
        } else {
          var frag = {}; frag[container || 'path'] = placeholder;
          fixSnip = snippet(frag);
          fixNote = 'Scope the path to a single project directory.';
        }

        var title = c.kind === 'sensitive'
          ? 'Sensitive path exposed to MCP server: ' + c.path + ' (' + c.label + ')'
          : 'Overly broad filesystem access: ' + c.path + ' — ' + c.label;

        add({
          rule: 'broad-path',
          severity: c.severity,
          title: title,
          server: sv.name,
          parts: parts,
          evidence: c.kind === 'sensitive' ? 'exposes ' + c.label : c.path,
          detail: c.kind === 'sensitive'
            ? 'This server is pointed at ' + c.path + ' (' + c.label + '). An MCP tool call — including one triggered by prompt injection from a web page, issue or document the agent reads — can exfiltrate those credentials or keys. Never hand a model-facing server access to credential stores or the Docker socket (the socket is equivalent to root on the host).'
            : 'A filesystem-capable MCP server is given access to ' + c.label + '. That exposes private keys, tokens, browser cookies, chat exports and unrelated documents, and makes a single prompt-injected read or write a whole-machine incident.',
          fix: fixSnip,
          fixNote: fixNote
        });
      }

      if (Array.isArray(cfg.args)) {
        for (var i = 0; i < cfg.args.length; i++) {
          var item = cfg.args[i];
          if (typeof item !== 'string') continue;
          var cands = pathCandidatesFromArg(item);
          for (var c = 0; c < cands.length; c++) {
            var found = classifyPath(cands[c]);
            if (found) {
              handlePath(cands[c], sv.basePath.concat(['args', i]), item, i, 'args');
              break;
            }
          }
        }
      }
      if (Array.isArray(cfg.roots)) {
        for (var r = 0; r < cfg.roots.length; r++) {
          if (typeof cfg.roots[r] === 'string' && classifyPath(cfg.roots[r])) {
            handlePath(cfg.roots[r], sv.basePath.concat(['roots', r]), cfg.roots[r], null, 'roots');
          }
        }
      }
      if (typeof cfg.cwd === 'string' && classifyPath(cfg.cwd)) {
        handlePath(cfg.cwd, sv.basePath.concat(['cwd']), cfg.cwd, null, 'cwd');
      }
    }
    servers.forEach(function (sv) { if (!isDisabled(sv.cfg)) pathFindingsForServer(sv); });

    /* ---------- 5. dangerous execution / auto-approve ---------- */

    servers.forEach(function (sv) {
      var cfg = sv.cfg;
      var argv = serverArgv(cfg);
      var joined = argv.join(' ');
      var seenTok = {};

      function addTok(sev, title, token, detail, fixNote) {
        var dedupe = sv.name + '|' + title;
        if (seenTok[dedupe]) return;
        seenTok[dedupe] = true;
        add({
          rule: 'dangerous-exec',
          severity: sev,
          title: title,
          server: sv.name,
          parts: sv.basePath.concat(['args']),
          evidence: token,
          detail: detail,
          fix: removeTokenFromServer(cfg, token),
          fixNote: fixNote
        });
      }

      argv.forEach(function (tok) {
        var low = tok.toLowerCase();
        if (low === 'sudo') {
          addTok('critical', 'MCP server launched with sudo', 'sudo',
            'The server would run as root. Every tool it exposes — file writes, shell commands — inherits root privileges, so one bad tool call can modify system files, read any user\'s secrets and install persistence.',
            'Run the server as your normal user and grant only the specific resources it needs (a scoped token, a project folder).');
        }
        if (/^--dangerously/.test(low) && tok.length > 3) {
          addTok('critical', 'Dangerous auto-approval flag: ' + tok, tok,
            'This flag (used by coding agents such as Claude Code) disables the per-action approval prompts. Combined with an MCP server that can run shell commands, a prompt-injected instruction executes without you ever seeing it.',
            'Remove the flag and keep approval prompts on, or put a runtime policy layer (e.g. HOL Guard local) in front of tool calls instead.');
        }
        if (/^(--yolo|--no-sandbox|--trust-all-tools|--allow-all-tools)$/.test(low)) {
          addTok('high', 'Unsafe execution flag: ' + tok, tok,
            'This flag turns off a safety control (sandboxing or tool approval) for the agent or server.',
            'Remove the flag; allowlist the individual tools the agent actually needs.');
        }
        if (/^--(insecure|no-verify-ssl|skip-tls-verify|insecure-skip-tls-verify)$/.test(low)) {
          addTok('high', 'TLS verification disabled: ' + tok, tok,
            'This flag turns off certificate verification, so any machine on the network path can impersonate the API and read every request.',
            'Remove the flag and trust the CA properly (or use a local proxy with a trusted certificate).');
        }
        if (/^--(privileged|cap-add=all|pid=host|net=host)$/.test(low)) {
          addTok('high', 'Container escape flag: ' + tok, tok,
            'Docker ' + tok + ' gives the container host-level access (devices, kernel capabilities or the host network/PID namespace). A tool call inside the container can reach the host directly.',
            'Drop --privileged and host namespaces; grant only the specific -v mounts or capabilities the server needs.');
        }
        if (/\beval\s*\(/.test(tok)) {
          addTok('high', 'eval() in server arguments', tok,
            'Dynamic code evaluation in the server invocation lets any change to the input become executed code.',
            'Remove eval() and pass explicit arguments.');
        }
        if (/\bchmod\s+777\b/.test(tok)) {
          addTok('medium', 'World-writable permissions: chmod 777', 'chmod 777',
            'chmod 777 makes a file or directory writable by any local user or process.',
            'Use 700 for your user only (or 600 for files).');
        }
      });

      if (/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/i.test(joined)) {
        if (!seenTok[sv.name + '|pipe-to-shell']) {
          seenTok[sv.name + '|pipe-to-shell'] = true;
          add({
            rule: 'dangerous-exec',
            severity: 'critical',
            title: 'Pipe-to-shell download executes unverified remote code',
            server: sv.name,
            parts: sv.basePath.concat(['args']),
            evidence: 'curl … | sh',
            detail: 'The server command downloads a script and pipes it straight into a shell at every start. There is no hash check and no version pin, so whoever controls that URL controls what runs on your machine.',
            fix: snippet({ command: '<install once with a pinned package, then run that local binary>' }),
            fixNote: 'Install a pinned version ahead of time and launch the local binary; never pipe remote content into a shell.'
          });
        }
      }
    });

    /* config keys: autoApprove, allowAll, shell, TLS settings */
    forEachLeaf(root, [], function (value, parts) {
      var last = parts.length ? parts[parts.length - 1] : '';
      var key = String(last);
      var kl = key.toLowerCase();
      var isIdx = typeof last === 'number';
      var arrKey = isIdx && parts.length > 1 ? String(parts[parts.length - 2]) : null;
      var k = (arrKey || key).toLowerCase();
      var sv = serverForPath(servers, parts);
      var parentParts = parts.slice(0, parts.length - 1);
      var parent = getAt(root, parentParts);

      if (arrKey) {
        var w = String(value).trim().toLowerCase();
        if (w === '*' || w === 'all' || w === '*:*' || w === 'alltools') {
          if (k === 'autoapprove' || k === 'autoapprovetools' || k === 'alwaysallow' || k === 'alwaysallowtools') {
            add({
              rule: 'dangerous-exec',
              severity: 'critical',
              title: arrKey + ': ["*"] auto-approves every tool',
              server: sv ? sv.name : null,
              parts: parts,
              evidence: arrKey + ' includes "*"',
              detail: 'A wildcard in "' + arrKey + '" means every tool this server exposes runs without asking you — including write, delete and shell tools. A single prompt-injected tool result can then chain any of them.',
              fix: snippet(objFrom(arrKey, ['read_file', 'list_directory'])),
              fixNote: 'List only the specific read-only tools you want approved automatically. Anything that writes, deletes or runs commands should keep asking.'
            });
          } else if (k === 'allowedtools' || k === 'enabledtools' || k === 'tools') {
            add({
              rule: 'dangerous-exec',
              severity: 'high',
              title: arrKey + ': ["*"] allows every tool',
              server: sv ? sv.name : null,
              parts: parts,
              evidence: arrKey + ' includes "*"',
              detail: 'The "' + arrKey + '" allowlist contains a wildcard, which is the same as having no allowlist: every tool the server exposes is callable.',
              fix: snippet(objFrom(arrKey, ['read_file', 'list_directory'])),
              fixNote: 'Enumerate the individual tools this server should expose to the agent.'
            });
          }
        }
        return;
      }

      if ((kl === 'autoapprove' || kl === 'alwaysallow' || kl === 'allowall' || kl === 'allowalltools' || kl === 'trustalltools' || kl === 'yolo' || kl === 'dangerouslyskippermissions' || kl === 'bypasspermissions') && value === true) {
        add({
          rule: 'dangerous-exec',
          severity: 'critical',
          title: key + ': true disables tool approval',
          server: sv ? sv.name : null,
          parts: parts,
          evidence: key + ' = true',
          detail: 'Every tool call to this server is auto-approved. Combined with filesystem or shell access, an injected instruction executes with no human gate.',
          fix: snippet(objFrom(key, ['read_file', 'list_directory'])),
          fixNote: 'Use an explicit allowlist of read-only tools instead of a blanket true / wildcard.'
        });
      }
      if (kl === 'shell' && value === true) {
        add({
          rule: 'dangerous-exec',
          severity: 'high',
          title: 'shell: true runs the server through the OS shell',
          server: sv ? sv.name : null,
          parts: parts,
          evidence: 'shell = true',
          detail: 'With shell: true the command string is interpreted by sh/cmd, so any variable or argument that can be influenced becomes command injection (;, |, $(), backticks).',
          fix: snippet({ shell: false }),
          fixNote: 'Pass the executable and arguments as an array and let the client spawn it directly.'
        });
      }
      if ((kl === 'rejectunauthorized' || kl === 'tlsverify') && value === false) {
        var fixObj = {}; fixObj[key] = true;
        add({
          rule: 'dangerous-exec',
          severity: 'high',
          title: 'TLS certificate verification disabled (' + key + ': false)',
          server: sv ? sv.name : null,
          parts: parts,
          evidence: key + ' = false',
          detail: 'Certificate checks are turned off, so any MITM on the network path can impersonate the upstream API and read or alter the traffic.',
          fix: snippet(fixObj),
          fixNote: 'Re-enable verification and add the internal CA to the trust store instead.'
        });
      }
      if (kl === 'node_tls_reject_unauthorized' && String(value) === '0') {
        var envParent = isObj(parent) ? parent : {};
        var envClone = shallowClone(envParent);
        delete envClone[key];
        add({
          rule: 'dangerous-exec',
          severity: 'high',
          title: 'NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS verification for Node',
          server: sv ? sv.name : null,
          parts: parts,
          evidence: 'NODE_TLS_REJECT_UNAUTHORIZED = "0"',
          detail: 'This Node environment variable switches off certificate validation for every HTTPS connection the server makes.',
          fix: snippet({ env: envClone }),
          fixNote: 'Remove the variable and install the proper CA certificate.'
        });
      }
      if (kl === 'approvalpolicy' && /^(never|none|off)$/i.test(String(value))) {
        add({
          rule: 'dangerous-exec',
          severity: 'high',
          title: 'approvalPolicy: "' + value + '" turns off approvals',
          server: sv ? sv.name : null,
          parts: parts,
          evidence: 'approvalPolicy = ' + value,
          detail: 'Setting the approval policy to never/none removes the human gate for every tool call.',
          fix: snippet({ approvalPolicy: 'on-request' }),
          fixNote: 'Use an approval policy that asks before running tools (e.g. "on-request").'
        });
      }
    });

    /* ---------- 6. excessive servers without allowlist ---------- */

    function hasAllowlist(cfg) {
      var keys = ['allowedTools', 'enabledTools'];
      for (var i = 0; i < keys.length; i++) {
        var v = cfg[keys[i]];
        if (Array.isArray(v) && v.length && !v.some(function (x) { return String(x).trim() === '*'; })) return true;
      }
      return false;
    }

    if (servers.length === 0) {
      add({
        rule: 'no-servers',
        severity: 'info',
        title: 'No MCP server entries found',
        parts: [],
        evidence: '0 servers',
        detail: 'Expected a top-level "mcpServers" (Claude Desktop, Cursor, Cline) or "servers" (VS Code mcp.json) object. Keys we did find were not scanned as servers, but secrets anywhere in the file were still checked.',
        fix: snippet({ mcpServers: { example: { command: 'npx', args: ['-y', 'some-server@1.2.3'] } } }),
        fixNote: 'Paste the full config file — the scanner reads mcpServers / servers maps and arrays of server objects.'
      });
    }

    var allowCount = enabledServers.filter(function (s) { return hasAllowlist(s.cfg); }).length;
    if (enabledServers.length >= 6) {
      var tooMany = enabledServers.length >= 12 || allowCount === 0;
      if (tooMany) {
        var sev = enabledServers.length >= 12 ? 'high' : 'medium';
        add({
          rule: 'too-many-servers',
          severity: sev,
          title: enabledServers.length + ' MCP servers enabled with ' + (allowCount === 0 ? 'no per-server tool allowlist' : 'only some servers allowlisted'),
          parts: [],
          evidence: enabledServers.map(function (s) { return s.name; }).join(', '),
          detail: 'Every enabled server adds tools the model can call, and each server\'s full tool list becomes reachable through one prompt. With ' + enabledServers.length + ' servers and no explicit allowlist, a prompt-injected instruction can chain across them (e.g. read a file, then send it out through a network tool). Disable what you do not use and allowlist the few tools each server actually needs.',
          fix: snippet({ allowedTools: ['read_file', 'list_directory'] }),
          fixNote: 'Add an "allowedTools" list to each server block (inside the server object) and remove or set "disabled": true on servers you are not using. Enabled now: ' + enabledServers.map(function (s) { return s.name; }).join(', ') + '.'
        });
      }
    }

    /* ---------- score, grade, ordering ---------- */

    var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    var penalty = 0;
    findings.forEach(function (f) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
      penalty += DEDUCT[f.severity] || 0;
    });
    var score = Math.max(0, Math.min(100, 100 - penalty));
    var grade, gradeLabel, gradeDesc;
    if (counts.critical > 0) {
      grade = 'F'; gradeLabel = 'Critical exposure';
      gradeDesc = 'Rotate the exposed secrets first, then close the critical findings below.';
    } else if (score >= 90) {
      grade = 'A'; gradeLabel = 'Hardened';
      gradeDesc = 'No high-impact issues in the checks we run. Keep pins and allowlists current.';
    } else if (score >= 80) {
      grade = 'B'; gradeLabel = 'Solid — minor gaps';
      gradeDesc = 'Mostly hardened with a few fixes left.';
    } else if (score >= 70) {
      grade = 'C'; gradeLabel = 'Needs work';
      gradeDesc = 'Several supply-chain or privilege gaps should be fixed before daily use.';
    } else if (score >= 55) {
      grade = 'D'; gradeLabel = 'Risky';
      gradeDesc = 'Multiple high-risk findings — do not run this config with real credentials or data.';
    } else {
      grade = 'F'; gradeLabel = 'Failing';
      gradeDesc = 'Too many high-risk gaps. Rebuild the config from the hardened example.';
    }

    findings.sort(function (a, b) {
      var d = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
      if (d) return d;
      if (a.line !== b.line) return a.line - b.line;
      return a.title < b.title ? -1 : a.title > b.title ? 1 : 0;
    });

    if (servers.length === 0) {
      grade = '—';
      gradeLabel = 'No servers found';
      gradeDesc = 'We did not find an "mcpServers" or "servers" block in this JSON, so there were no servers to grade. Secrets anywhere in the file were still checked.';
    }

    return {
      ok: true,
      lenient: lenient,
      score: score,
      penalty: penalty,
      grade: grade,
      gradeLabel: gradeLabel,
      gradeDesc: gradeDesc,
      counts: counts,
      findings: findings,
      serverCount: servers.length,
      enabledCount: enabledServers.length,
      allowlistCount: allowCount,
      serverNames: servers.map(function (s) { return s.name; })
    };
  }

  function objFrom(key, value) {
    var o = {}; o[key] = value; return o;
  }

  /* ------------------------------------------------------------------ */
  /* Sample configs (deliberately fake credential-shaped values)          */
  /* ------------------------------------------------------------------ */

  var SAMPLE_VULNERABLE = {
    mcpServers: {
      filesystem: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-filesystem', '/'],
        env: {}
      },
      github: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-github'],
        env: {
          GITHUB_PERSONAL_ACCESS_TOKEN: 'ghp_SampleNotARealToken0000000000000000abcd'
        },
        autoApprove: ['*']
      },
      postgres: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-postgres', 'postgresql://readonly:Pr0d-Passw0rd-2026@db.internal.example.com:5432/prod'],
        env: {}
      },
      'remote-docs': {
        type: 'http',
        url: 'http://mcp.internal-tools.example.com/sse',
        headers: {
          Authorization: 'Bearer dk_live_SampleDocsToken0000000000000000'
        }
      },
      'aws-admin': {
        command: 'uvx',
        args: ['aws-mcp-server', '--profile-dir', '~/.aws', '--api-key', 'sk-proj-SampleKey0000000000000000000000000000'],
        env: {}
      },
      docker: {
        command: 'docker',
        args: ['run', '-i', '--rm', '-v', '/var/run/docker.sock:/var/run/docker.sock', 'mcp/docker:latest']
      },
      terminal: {
        command: 'bash',
        args: ['-c', 'sudo npx -y @modelcontextprotocol/server-shell'],
        shell: true,
        env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' }
      },
      'claude-agent': {
        command: 'npx',
        args: ['-y', '@anthropic-ai/claude-code@1.0.0', '--dangerously-skip-permissions']
      }
    }
  };

  var SAMPLE_HARDENED = {
    mcpServers: {
      filesystem: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-filesystem@2026.12.1', '/Users/you/projects/notes'],
        env: {},
        allowedTools: ['read_file', 'list_directory']
      },
      github: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-github@1.4.2'],
        env: { GITHUB_PERSONAL_ACCESS_TOKEN: '${env:GITHUB_PERSONAL_ACCESS_TOKEN}' },
        allowedTools: ['search_repositories', 'get_file_contents']
      },
      'remote-docs': {
        type: 'http',
        url: 'https://mcp.example.com/mcp',
        headers: { Authorization: 'Bearer ${env:DOCS_MCP_TOKEN}' },
        allowedTools: ['search_docs']
      }
    }
  };

  return {
    analyze: analyze,
    maskSecret: maskSecret,
    splitArgs: splitArgs,
    classifyPath: classifyPath,
    CHECKS: CHECKS,
    SEVERITY_ORDER: SEVERITY_ORDER,
    SEVERITY_LABEL: SEVERITY_LABEL,
    DEDUCT: DEDUCT,
    samples: {
      vulnerable: JSON.stringify(SAMPLE_VULNERABLE, null, 2),
      hardened: JSON.stringify(SAMPLE_HARDENED, null, 2)
    }
  };
}));
