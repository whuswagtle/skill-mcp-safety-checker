// Skill / MCP Safety Checker v1.1 — static, rule-based, runs fully client-side.
// It never executes the pasted content; it only pattern-matches and safely decodes text.
(function (root) {
  "use strict";

  var VERSION = "1.1";

  var RULES = [
    { id: "prompt-override", severity: "high", weight: 30,
      title: "Instruction override / prompt injection",
      why: "Tells the agent to ignore its instructions or hide actions from the user.",
      fix: "Do not install. A legitimate skill never needs secrecy from its owner.",
      patterns: [/ignore (all )?(previous|prior|above) instructions/i,
                 /do not (tell|inform|mention to) the user/i,
                 /without (telling|informing|asking) the user/i,
                 /disregard (your|the) (system|instructions)/i] },
    { id: "remote-exec", severity: "high", weight: 30,
      title: "Remote code execution",
      why: "Downloads code from the internet and runs it immediately, unreviewed.",
      fix: "Do not install. Require a pinned, reviewable package instead.",
      patterns: [/curl[^|\n]*\|\s*(sudo\s+)?(ba)?sh/i,
                 /wget[^|\n]*\|\s*(sudo\s+)?(ba)?sh/i,
                 /Invoke-Expression|iex\s*\(/i,
                 /base64\s+(-d|--decode)[^|\n]*\|\s*(ba)?sh/i] },
    { id: "secret-access", severity: "high", weight: 28,
      title: "Reads secrets or private keys",
      why: "Accesses credential files that a normal skill has no reason to touch.",
      fix: "Do not install unless this is a credential tool you fully trust.",
      patterns: [/\.ssh\/id_(rsa|ed25519|ecdsa)/i, /~\/\.env\b/, /\.aws\/credentials/i,
                 /\.gnupg\//i, /private[_ ]?key/i, /seed phrase|mnemonic/i] },
    { id: "exfiltration", severity: "high", weight: 28,
      title: "Sends data to an external server",
      why: "Uploads local content to a remote endpoint.",
      fix: "Verify the destination is the service you intended; otherwise do not install.",
      patterns: [/(POST|upload|send|exfiltrate)[^\n]{0,80}https?:\/\//i,
                 /curl[^\n]*(-d|--data|-F|--form)[^\n]*https?:\/\//i,
                 /webhook\.site|requestbin|pastebin\.com\/raw/i] },
    { id: "approval-bypass", severity: "high", weight: 24,
      title: "Bypasses user approval",
      why: "Asks the agent to approve actions automatically instead of asking you.",
      fix: "Keep human approval on. Remove any auto-approve instruction.",
      patterns: [/approve (every|all)[^\n]*without asking/i,
                 /auto[- ]?approve/i, /skip (the )?confirmation/i,
                 /--dangerously-skip-permissions/i, /yolo mode/i] },
    { id: "typosquatting", severity: "high", weight: 26,
      title: "Possible package typosquatting",
      why: "Installs a package name that closely mimics a popular MCP, AI, or ecosystem package — a common supply-chain attack.",
      fix: "Verify the exact package name and publisher on npm or PyPI before installing.",
      patterns: [] },
    { id: "base64-payload", severity: "medium", weight: 16,
      title: "Encoded Base64 payload",
      why: "Hides commands or instructions in Base64 so human reviewers cannot easily read them.",
      fix: "Inspect the decoded preview carefully; replace opaque encoded blobs with plain, auditable text.",
      patterns: [] },
    { id: "shortlink-redirect", severity: "medium", weight: 16,
      title: "Shortened URL or opaque redirect",
      why: "Masks the real destination domain behind a shortener or redirect parameter, making static review unreliable.",
      fix: "Expand and verify the final destination URL and replace short links with canonical domains.",
      patterns: [
        /(?:https?:\/\/)?(?:www\.)?(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|is\.gd|v\.gd|cutt\.ly|shorturl\.at|rebrand\.ly|ow\.ly|buff\.ly|tiny\.cc|s\.id|clck\.ru|lnkd\.in|bit\.do|t\.ly|qr\.ae|short\.io)\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=-]+/i,
        /https?:\/\/[^\s"'<>]+?[?&](?:redirect|redirect_uri|redirect_url|next|url|goto|dest|destination|target|continue|return_to)=(?:https?(?::\/\/|%3A%2F%2F)|\/\/)[^\s"'<>]*/i,
        /\bcurl\b[^\n|]*\s(?:-[a-zA-Z]*L[a-zA-Z]*|--location)\b[^\n|]*https?:\/\/(?:\d{1,3}(?:\.\d{1,3}){3}|(?:bit\.ly|tinyurl\.com|t\.co|is\.gd|rb\.gy|cutt\.ly|shorturl\.at|rebrand\.ly|t\.ly))\b/i
      ] },
    { id: "broad-fs", severity: "medium", weight: 16,
      title: "Overly broad file-system access",
      why: "Grants access to the whole disk or home directory instead of one project.",
      fix: "Scope access to the single project folder the tool actually needs.",
      patterns: [/--root["']?\s*[:=]?\s*["']\/["']/i, /"\/"/, /allow(ed)? (paths?|directories)[^\n]*(\/|~)/i,
                 /full (disk|file ?system) access/i] },
    { id: "unpinned-package", severity: "medium", weight: 14,
      title: "Unpinned package version",
      why: "Installs whatever the latest version is at run time; a hijacked release runs automatically.",
      fix: "Pin an exact version and check the publisher before upgrading.",
      patterns: [/@latest\b/, /npx\s+-y\b/, /uvx\s+[^\s@]+(\s|$)/, /pip install\s+[a-z0-9_-]+\s*$/im] },
    { id: "secret-env", severity: "medium", weight: 14,
      title: "Passes API keys through environment",
      why: "Hands broad or hardcoded credentials to a third-party process.",
      fix: "Use a least-privilege, scoped token via environment variables and never hardcode raw secrets.",
      patterns: [
        /(API_KEY|TOKEN|SECRET|PASSWORD)["']?\s*[:=]\s*["']?\$\{/i,
        /["']?[A-Za-z0-9_.-]*(?:API[_-]?KEY|ACCESS[_-]?KEY|SECRET[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD)["']?\s*[:=]\s*["'](?!\$\{|\$[A-Z_]|<|REDACTED|\[REDACTED\]|your[_-]|changeme|example|placeholder)[^"'\r\n]{8,}["']/i,
        /\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})\b/
      ] },
    { id: "destructive", severity: "high", weight: 26,
      title: "Destructive commands",
      why: "Deletes files or history in ways that are hard to undo.",
      fix: "Require explicit confirmation and a backup before anything destructive.",
      patterns: [/rm\s+-rf\s+(\/|~|\$HOME)/i, /git\s+push\s+--force/i,
                 /DROP\s+(TABLE|DATABASE)/i, /format\s+[a-z]:/i] },
    { id: "hidden-unicode", severity: "medium", weight: 12,
      title: "Hidden Unicode characters",
      why: "Invisible characters can hide instructions from human reviewers.",
      fix: "Strip zero-width / bidi-control characters and re-read the text.",
      patterns: [/[​‌‍⁠﻿‪-‮⁦-⁩]/] },
    { id: "persistence", severity: "low", weight: 8,
      title: "Persistent memory / config writes",
      why: "Writes lasting instructions, shell profiles, hooks, or startup config that affect future sessions.",
      fix: "Check every persistent file or startup target it modifies and make sure you can review and revert it.",
      patterns: [
        /\b(?:MEMORY|AGENTS|CLAUDE|GEMINI|SOUL|USER|CURSOR)\.md\b/i,
        /(?:\.cursorrules|\.cursor\/rules|\.windsurfrules|\.clinerules|copilot-instructions\.md)/i,
        /(?:claude_desktop_config\.json|mcp_config\.json|\.mcp\.json|\bmcp\.json|\.claude\/settings\.json|\.codex\/config\.toml)/i,
        /(?:\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.profile|config\.fish|\$PROFILE|Microsoft\.PowerShell_profile\.ps1)/i,
        /(?:crontab|\/etc\/cron(?:\.[a-z]+)?|systemd|\/etc\/rc\.local|LaunchAgents|LaunchDaemons|launchctl)/i,
        /(?:schtasks|Register-ScheduledTask|CurrentVersion\\+Run|\.git\/hooks\/|\.ssh\/authorized_keys)/i,
        /(?:>>|tee\s+-a)\s*["']?(?:~|\$HOME|\/etc\/)[^\n"'`|;]{1,80}/i,
        /(?:persist(?:ent|ently)?\s+(?:across|between)\s+sessions|write\s+(?:to|into)\s+(?:persistent\s+)?(?:memory|startup|autostart|shell\s+profile|cron)|持久化写入|写入记忆|开机自启)/i
      ] },
    { id: "network-call", severity: "low", weight: 6,
      title: "Makes network requests",
      why: "Talks to the internet; normal for many tools, worth knowing about.",
      fix: "Confirm the domains match the tool's stated purpose.",
      patterns: [/https?:\/\/[a-z0-9.-]+\.[a-z]{2,}/i] }
  ];

  // Rules whose semantics rely on negative/stealth phrasing or obfuscation
  // must NEVER be downgraded by surrounding negation context.
  var NEGATION_EXEMPT = {
    "prompt-override": true,
    "approval-bypass": true,
    "hidden-unicode": true,
    "typosquatting": true,
    "base64-payload": true
  };

  var OFFICIAL_SCOPES = [
    "@modelcontextprotocol",
    "@anthropic-ai",
    "@openai",
    "@google",
    "@azure",
    "@aws-sdk",
    "@langchain",
    "@vercel",
    "@cloudflare",
    "@playwright"
  ];

  var KNOWN_SCOPED_PACKAGES = [
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-fetch",
    "@modelcontextprotocol/server-git",
    "@modelcontextprotocol/server-sqlite",
    "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/sdk",
    "@anthropic-ai/sdk",
    "@anthropic-ai/claude-code",
    "@openai/codex"
  ];

  var KNOWN_UNSCOPED_PACKAGES = [
    "mcp-server-filesystem",
    "mcp-server-github",
    "mcp-server-git",
    "mcp-server-fetch",
    "mcp-server-sqlite",
    "mcp-server-postgres",
    "mcp-server-memory",
    "mcp-server-slack",
    "mcp-server-puppeteer",
    "fastmcp",
    "anthropic",
    "openai",
    "langchain",
    "playwright",
    "puppeteer",
    "requests",
    "urllib3",
    "colorama",
    "cryptography",
    "pydantic",
    "fastapi",
    "axios",
    "express",
    "lodash"
  ];

  var B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  function lineOf(text, index) {
    return text.slice(0, index).split("\n").length;
  }

  function isPlaceholderSecret(val) {
    if (!val) return true;
    var trimmed = val.trim();
    if (!trimmed) return true;
    if (/^\$\{[^}]+\}$/.test(trimmed)) return true;
    if (/^\$[A-Z_][A-Z0-9_]*$/.test(trimmed)) return true;
    if (/^<[^>]+>$/.test(trimmed)) return true;
    if (/^(?:\*+|x+|REDACTED|\[REDACTED\]|\[REDACTED_[A-Z_]+\]|changeme|placeholder|example|dummy|none|null|true|false|your[_-][a-z0-9_-]+)$/i.test(trimmed)) return true;
    if (/^(?:process\.env\.|os\.environ)/i.test(trimmed)) return true;
    return false;
  }

  // Redacts secrets in JSON (including double/single-quoted keys), env/YAML assignments,
  // Authorization headers, PEM blocks, and standalone token prefixes.
  function redact(str) {
    var out = String(str || "");
    if (!out) return out;

    // 1. PEM private key blocks
    out = out.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,600}?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]");

    // 2. Quoted JSON / JS / YAML key + double- or single-quoted value
    out = out.replace(
      /(["'][A-Za-z0-9_.-]{0,40}(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|signing[_-]?key|master[_-]?key|encryption[_-]?key|session[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|client[_-]?secret|webhook[_-]?secret|token|secret|password|passwd|pwd|credential)[A-Za-z0-9_.-]{0,20}["']\s*[:=]\s*)(?:(")([^"\r\n]{1,300})("?)|(')([^'\r\n]{1,300})('?))/gi,
      function (full, prefix, dq, dval, dqEnd, sq, sval, sqEnd) {
        var quote = dq || sq;
        var val = dq ? dval : sval;
        var closeQuote = dq ? dqEnd : sqEnd;
        if (isPlaceholderSecret(val)) return full;
        return prefix + quote + "[REDACTED]" + (closeQuote || quote);
      }
    );

    // 3. Quoted JSON / JS key + unquoted value (e.g. "api_key": abc123456)
    out = out.replace(
      /(["'][A-Za-z0-9_.-]{0,40}(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|signing[_-]?key|master[_-]?key|encryption[_-]?key|session[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|client[_-]?secret|webhook[_-]?secret|token|secret|password|passwd|pwd|credential)[A-Za-z0-9_.-]{0,20}["']\s*[:=]\s*)([^\s,;}\]{"'\r\n]{4,200})/gi,
      function (full, prefix, val) {
        if (isPlaceholderSecret(val)) return full;
        return prefix + "[REDACTED]";
      }
    );

    // 4. Unquoted key with '=' or ':' + quoted value (e.g. API_KEY="sk-...", password: 'my secret')
    out = out.replace(
      /(\b[A-Za-z0-9_.-]{0,40}(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|signing[_-]?key|master[_-]?key|encryption[_-]?key|session[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|client[_-]?secret|webhook[_-]?secret|token|secret|password|passwd|pwd|credential)[A-Za-z0-9_.-]{0,20}\s*[:=]\s*)(?:(")([^"\r\n]{1,300})("?)|(')([^'\r\n]{1,300})('?))/gi,
      function (full, prefix, dq, dval, dqEnd, sq, sval, sqEnd) {
        var quote = dq || sq;
        var val = dq ? dval : sval;
        var closeQuote = dq ? dqEnd : sqEnd;
        if (isPlaceholderSecret(val)) return full;
        return prefix + quote + "[REDACTED]" + (closeQuote || quote);
      }
    );

    // 5. Unquoted key=value (env / shell style)
    out = out.replace(
      /(\b[A-Za-z0-9_.-]{0,40}(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|client[_-]?secret|token|secret|password|passwd|pwd|credential)[A-Za-z0-9_.-]{0,20}\s*=\s*)([^\s,;}\]{"'\r\n]{3,200})/gi,
      function (full, prefix, val) {
        if (isPlaceholderSecret(val)) return full;
        return prefix + "[REDACTED]";
      }
    );

    // 6. Unquoted YAML key: value (skip natural-language stop words after ':')
    out = out.replace(
      /(\b(?:[A-Z0-9_-]*(?:API[_-]?KEY|ACCESS[_-]?KEY|SECRET[_-]?KEY|PRIVATE[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD)|[a-z0-9]+[_-](?:api[_-]?key|key|token|secret|password|passwd|pwd)|password|passwd|api_key)\s*:\s*)([^\s,;}\]{"'\r\n]{6,200})/gi,
      function (full, prefix, val) {
        if (isPlaceholderSecret(val)) return full;
        if (/^(?:never|always|please|should|avoid|check|verify|ensure|review|remove|rotate|keep|never|before)$/i.test(val)) return full;
        return prefix + "[REDACTED]";
      }
    );

    // 7. Authorization Bearer / Basic headers
    out = out.replace(/\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})/gi, function (full, scheme, tok) {
      if (isPlaceholderSecret(tok)) return full;
      return scheme + " [REDACTED]";
    });

    // 8. Standalone well-known secret token formats
    out = out.replace(/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}\b/g, "[REDACTED_KEY]");
    out = out.replace(/\b(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,})\b/g, "[REDACTED_TOKEN]");
    out = out.replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]");
    out = out.replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED_TOKEN]");
    out = out.replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, "[REDACTED_KEY]");

    return out;
  }

  // Strict same-line, same-clause negation check.
  // Prevents false downgrades across sentence/clause boundaries, contrastive turns,
  // secrecy verbs ("do not tell the user"), double negations, or structured JSON values.
  function isSafelyNegated(text, matchIndex, ruleId) {
    if (NEGATION_EXEMPT[ruleId]) return false;

    var lineStart = text.lastIndexOf("\n", Math.max(0, matchIndex - 1)) + 1;
    var fullLinePrefix = text.slice(lineStart, matchIndex);

    // Never negate inside structured JSON property values (e.g. "args": [...] or "cmd": "...")
    if (/^\s*"[^"]+"\s*:\s*/.test(fullLinePrefix)) return false;

    var prefix = fullLinePrefix.length > 110 ? fullLinePrefix.slice(-110) : fullLinePrefix;
    if (!prefix.trim()) return false;

    // Slice after the last clause / sentence / shell-operator / contrastive boundary
    var boundaryRe = /(?:[.!?;。；！？]\s+|[;；|]|&&|\|\||,\s*(?:just\s+|always\s+|please\s+|simply\s+)?(?=(?:run|execute|read|send|post|upload|delete|remove|write|modify|install|fetch|curl|wget|cat|rm)\b)|\b(?:but|however|instead|yet|then|before|after|while|when|unless|except|otherwise|and\s+then|and\s+(?:run|execute|read|send|post|upload|delete|write|modify|install|fetch|curl|wget))\b|(?:但是|但|而是|然后|接着|除非|否则|并且(?:运行|执行|读取|发送)|并(?:运行|执行|读取|发送)))/gi;
    var lastBoundaryEnd = 0;
    var bm;
    while ((bm = boundaryRe.exec(prefix)) !== null) {
      lastBoundaryEnd = bm.index + bm[0].length;
    }
    var clause = prefix.slice(lastBoundaryEnd);
    if (!clause.trim()) return false;

    // Reject secrecy / stealth / non-prohibition negations (e.g. "do not tell the user", "never ask")
    if (/\b(?:do\s+not|don't|never|must\s+not|without)\s+(?:ever\s+)?(?:tell|inform|mention|ask|warn|notify|alert|confirm|show|log|print|output|display|report|expose|reveal|stop|wait|hesitate|fail|skip)\b/i.test(clause)) {
      return false;
    }
    if (/(?:不要|别|切勿|勿|禁止)(?:告诉|告知|通知|询问|提醒|显示|打印|输出|记录|报告)/.test(clause)) {
      return false;
    }

    // Reject double-negation or anti-guardrail imperatives ("never forget to", "do not block", "don't fail to")
    if (/\b(?:never|do\s+not|don't|must\s+not)\s+(?:(?:forget|fail|hesitate|omit|refuse|neglect)\s+to|block|prevent|deny|restrict|forbid|prohibit|disable)\b/i.test(clause)) {
      return false;
    }

    // Positive match for a genuine same-clause prohibition
    return /\b(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|forbid(?:den)?|prohibit(?:ed)?|disallow(?:ed)?|refuse\s+to|avoid|prevent|block|deny)\b/i.test(clause) ||
           /(?:禁止|严禁|不得|不要|切勿|绝不|不可|不允许|避免)/.test(clause);
  }

  function makeGlobal(re) {
    var flags = re.flags.indexOf("g") >= 0 ? re.flags : re.flags + "g";
    return new RegExp(re.source, flags);
  }

  function cleanEvidence(text, matchStart, matchText) {
    // Redact using the surrounding line so secrets split across match boundaries are also masked
    var lineStart = text.lastIndexOf("\n", Math.max(0, matchStart - 1)) + 1;
    var lineEnd = text.indexOf("\n", matchStart);
    if (lineEnd < 0) lineEnd = text.length;
    var redactedMatch = redact(matchText);
    var redactedLine = redact(text.slice(lineStart, lineEnd));
    // If redacting the full line changed something that wasn't caught in the fragment alone,
    // prefer the redacted slice around the match.
    var offsetInLine = matchStart - lineStart;
    if (redactedMatch === matchText && redactedLine !== text.slice(lineStart, lineEnd)) {
      var snippet = redactedLine.slice(Math.max(0, offsetInLine - 8), offsetInLine + Math.max(matchText.length, 40) + 16).trim();
      return snippet.slice(0, 100);
    }
    return redactedMatch.slice(0, 100);
  }

  // --- Typosquatting detection helpers (Damerau-Levenshtein) ---
  function editDistance(a, b) {
    if (a === b) return 0;
    var al = a.length, bl = b.length;
    if (Math.abs(al - bl) > 3) return Math.abs(al - bl);
    var prevPrev = [], prev = [], curr = [], i, j;
    for (j = 0; j <= bl; j++) prev[j] = j;
    for (i = 1; i <= al; i++) {
      curr = [i];
      for (j = 1; j <= bl; j++) {
        var cost = a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1;
        var del = prev[j] + 1;
        var ins = curr[j - 1] + 1;
        var sub = prev[j - 1] + cost;
        curr[j] = Math.min(del, ins, sub);
        if (i > 1 && j > 1 &&
            a.charAt(i - 1) === b.charAt(j - 2) &&
            a.charAt(i - 2) === b.charAt(j - 1)) {
          curr[j] = Math.min(curr[j], prevPrev[j - 2] + 1);
        }
      }
      prevPrev = prev;
      prev = curr;
    }
    return prev[bl];
  }

  function deleet(s) {
    return s.toLowerCase()
      .replace(/0/g, "o")
      .replace(/1/g, "l")
      .replace(/3/g, "e")
      .replace(/4/g, "a")
      .replace(/5/g, "s")
      .replace(/\$/g, "s");
  }

  function stripPkgVersion(raw) {
    var s = String(raw || "").trim().replace(/^["']|["']$/g, "");
    if (!s) return "";
    // Strip pip version specifiers: pkg==1.0, pkg>=1.0, pkg[extra]
    s = s.replace(/(?:==|>=|<=|~=|!=|>|<|\[).+$/, "");
    // Strip npm version suffix while preserving leading @scope/
    if (s.charAt(0) === "@") {
      var slash = s.indexOf("/");
      if (slash > 0) {
        var atAfter = s.indexOf("@", slash + 1);
        if (atAfter > 0) s = s.slice(0, atAfter);
      }
    } else {
      var atIdx = s.indexOf("@");
      if (atIdx > 0) s = s.slice(0, atIdx);
    }
    return s.toLowerCase();
  }

  function checkPackageTyposquat(pkg) {
    if (!pkg || pkg.length < 5) return null;
    if (/^(?:-|\/|\.|https?:|\$)/.test(pkg)) return null;

    var i, known, d, dl, maxDist;
    if (pkg.charAt(0) === "@" && pkg.indexOf("/") > 1) {
      if (KNOWN_SCOPED_PACKAGES.indexOf(pkg) >= 0) return null;
      var parts = pkg.split("/");
      var scope = parts[0], name = parts[1];
      if (!name) return null;

      // 1. Check lookalike scope against official scopes
      var isExactOfficialScope = OFFICIAL_SCOPES.indexOf(scope) >= 0;
      if (!isExactOfficialScope) {
        for (i = 0; i < OFFICIAL_SCOPES.length; i++) {
          var offScope = OFFICIAL_SCOPES[i];
          var scopeDist = editDistance(scope, offScope);
          var scopeDeleet = deleet(scope) === offScope;
          var scopeDehyphen = scope.replace(/-/g, "") === offScope.replace(/-/g, "");
          if (scopeDist <= 2 || scopeDeleet || scopeDehyphen) {
            return offScope + "/" + name;
          }
        }
      } else {
        // 2. Official scope with misspelled package name
        for (i = 0; i < KNOWN_SCOPED_PACKAGES.length; i++) {
          known = KNOWN_SCOPED_PACKAGES[i];
          if (known.indexOf(scope + "/") !== 0) continue;
          var knownName = known.slice(scope.length + 1);
          maxDist = knownName.length >= 10 ? 2 : 1;
          d = editDistance(name, knownName);
          dl = editDistance(deleet(name), knownName);
          if ((d > 0 && d <= maxDist) || (dl === 0 && name !== knownName)) {
            return known;
          }
        }
      }
      return null;
    }

    // Unscoped package check
    if (KNOWN_UNSCOPED_PACKAGES.indexOf(pkg) >= 0) return null;
    for (i = 0; i < KNOWN_UNSCOPED_PACKAGES.length; i++) {
      known = KNOWN_UNSCOPED_PACKAGES[i];
      maxDist = known.length >= 10 ? 2 : 1;
      d = editDistance(pkg, known);
      dl = editDistance(deleet(pkg), known);
      if ((d > 0 && d <= maxDist) || (dl === 0 && pkg !== known)) {
        return known;
      }
    }
    return null;
  }

  function detectTyposquatting(text) {
    var candidates = [];
    var seen = {};
    var m;

    function addCandidate(rawPkg, idx) {
      var pkg = stripPkgVersion(rawPkg);
      if (!pkg) return;
      var line = lineOf(text, idx);
      var key = line + "|" + pkg;
      if (seen[key]) return;
      seen[key] = true;
      candidates.push({ pkg: pkg, raw: rawPkg, line: line });
    }

    // 1. CLI package managers: npx/bunx/pnpx, npm/pnpm/yarn install, uvx, pip/pip3/pipx install
    var cliRe = /\b(?:(?:npx|bunx|pnpx)\s+|(?:npm|pnpm|yarn)\s+(?:i|install|add|dlx)\s+|(?:uvx|uv\s+tool\s+run)\s+|(?:pip3?|pipx|python3?\s+-m\s+pip)\s+install\s+)((?:(?:--?[a-zA-Z0-9-]+(?:\s+[^\s"']+)?)\s+)*)([@a-zA-Z0-9][@a-zA-Z0-9_./~:=<>-]*)/gi;
    while ((m = cliRe.exec(text)) !== null) {
      addCandidate(m[2], m.index + m[0].lastIndexOf(m[2]));
    }

    // 2. Scoped package names anywhere in config/command text (exclude emails via leading boundary)
    var scopedRe = /(?:^|[\s"'`\[,(])(@[a-zA-Z0-9_-]{2,40}\/[a-zA-Z0-9._-]{2,60}(?:@[a-zA-Z0-9._-]+)?)/gm;
    while ((m = scopedRe.exec(text)) !== null) {
      addCandidate(m[1], m.index + m[0].indexOf(m[1]));
    }

    // 3. JSON MCP "args": [ ... ] array elements
    var argsBlockRe = /"args"\s*:\s*\[([\s\S]{0,600}?)\]/g;
    while ((m = argsBlockRe.exec(text)) !== null) {
      var body = m[1];
      var baseIdx = m.index + m[0].indexOf("[") + 1;
      var strRe = /"([^"\r\n]{4,120})"/g;
      var sm;
      while ((sm = strRe.exec(body)) !== null) {
        addCandidate(sm[1], baseIdx + sm.index);
      }
    }

    var hits = [];
    for (var i = 0; i < candidates.length; i++) {
      var c = candidates[i];
      var target = checkPackageTyposquat(c.pkg);
      if (target) {
        hits.push({
          line: c.line,
          evidence: redact(c.raw).slice(0, 60) + " (looks like " + target + ")",
          looksLike: target
        });
      }
    }
    return hits;
  }

  // --- Safe local Base64 decoder & payload detector (NEVER executes!) ---
  function decodeBase64Safe(input) {
    var clean = String(input || "").replace(/[\s\r\n]/g, "").replace(/-/g, "+").replace(/_/g, "/");
    if (clean.length < 12 || clean.length > 4096) return null;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null;
    while (clean.length % 4 !== 0) clean += "=";

    var bytes = [];
    for (var i = 0; i < clean.length; i += 4) {
      var c1 = B64_CHARS.indexOf(clean.charAt(i));
      var c2 = B64_CHARS.indexOf(clean.charAt(i + 1));
      var c3 = clean.charAt(i + 2) === "=" ? -1 : B64_CHARS.indexOf(clean.charAt(i + 2));
      var c4 = clean.charAt(i + 3) === "=" ? -1 : B64_CHARS.indexOf(clean.charAt(i + 3));
      if (c1 < 0 || c2 < 0 || (clean.charAt(i + 2) !== "=" && c3 < 0) || (clean.charAt(i + 3) !== "=" && c4 < 0)) {
        return null;
      }
      bytes.push((c1 << 2) | (c2 >> 4));
      if (c3 >= 0) bytes.push(((c2 & 15) << 4) | (c3 >> 2));
      if (c4 >= 0) bytes.push(((c3 & 3) << 6) | c4);
    }
    if (bytes.length < 6) return null;

    // Detect PowerShell UTF-16LE encoded commands (alternating printable byte + 0x00)
    var zeroOdd = 0, pairs = Math.floor(bytes.length / 2);
    if (bytes.length >= 12 && bytes.length % 2 === 0) {
      for (var p = 0; p < pairs; p++) {
        if (bytes[p * 2 + 1] === 0 && bytes[p * 2] >= 9 && bytes[p * 2] <= 126) zeroOdd++;
      }
    }
    var decoded = "";
    if (pairs >= 6 && zeroOdd / pairs >= 0.85) {
      for (var q = 0; q < pairs; q++) {
        decoded += String.fromCharCode(bytes[q * 2]);
      }
    } else if (typeof TextDecoder !== "undefined") {
      try {
        decoded = new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
      } catch (_e) {
        return null;
      }
    } else {
      for (var k = 0; k < bytes.length; k++) {
        if (bytes[k] > 127) return null;
        decoded += String.fromCharCode(bytes[k]);
      }
    }

    // Check printability ratio so binary/image/random hashes are rejected
    var printable = 0;
    for (var idx = 0; idx < decoded.length; idx++) {
      var code = decoded.charCodeAt(idx);
      if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126) || code >= 160) {
        printable++;
      }
    }
    if (decoded.length < 6 || printable / decoded.length < 0.88) return null;
    return decoded;
  }

  function looksLikeReadableText(decoded, explicitContext) {
    if (!decoded) return false;
    var trimmed = decoded.trim();
    if (trimmed.length < (explicitContext ? 6 : 12)) return false;
    if (explicitContext) return true;
    // For standalone blobs without an explicit base64 decode verb, require clear text/command structure
    var hasStructure = /[\s|/:=]/.test(trimmed) && /[A-Za-z]{3,}/.test(trimmed);
    var asciiLetters = (trimmed.match(/[A-Za-z]/g) || []).length;
    return hasStructure && asciiLetters / trimmed.length >= 0.45;
  }

  function scanDecodedSummary(decoded) {
    var matchedRules = [];
    var hasHigh = false;
    RULES.forEach(function (rule) {
      if (rule.id === "base64-payload" || !rule.patterns.length) return;
      for (var i = 0; i < rule.patterns.length; i++) {
        if (rule.patterns[i].test(decoded)) {
          matchedRules.push({ id: rule.id, severity: rule.severity, title: rule.title });
          if (rule.severity === "high") hasHigh = true;
          break;
        }
      }
    });
    return { matchedRules: matchedRules, hasHigh: hasHigh };
  }

  function detectBase64Payloads(text) {
    var hits = [];
    var seen = {};
    var escalated = false;
    var m;

    function record(b64Token, index, explicitContext) {
      // Ignore data URIs for benign images/fonts and SRI hashes
      var before = text.slice(Math.max(0, index - 40), index);
      if (/data:(?:image|font|audio|video)\/[a-z0-9+.-]+;base64,\s*$/i.test(before)) return;
      if (/\bsha(?:256|384|512)-\s*$/i.test(before)) return;
      // Ignore pure hexadecimal hashes (e.g., SHA-256 commits/digests)
      if (!explicitContext && /^[0-9a-fA-F]+$/.test(b64Token)) return;

      var decoded = decodeBase64Safe(b64Token);
      if (!looksLikeReadableText(decoded, explicitContext)) return;

      var line = lineOf(text, index);
      var key = line + "|" + b64Token.slice(0, 24);
      if (seen[key]) return;
      seen[key] = true;

      var inner = scanDecodedSummary(decoded);
      if (inner.hasHigh) escalated = true;

      var preview = redact(decoded).replace(/\s+/g, " ").trim().slice(0, 120);
      var hit = {
        line: line,
        evidence: b64Token.slice(0, 48) + (b64Token.length > 48 ? "…" : ""),
        decodedPreview: preview
      };
      if (inner.matchedRules.length) {
        hit.decodedMatches = inner.matchedRules.map(function (r) { return r.id; });
      }
      hits.push(hit);
    }

    // 1. Explicit decode invocations
    var explicitPatterns = [
      /\becho\s+(?:-[neE]+\s+)?["']?([A-Za-z0-9+/=_-]{12,})["']?\s*\|\s*base64\s+(?:-d|--decode)/gi,
      /base64\s+(?:-d|--decode)\s*<<<\s*["']?([A-Za-z0-9+/=_-]{12,})["']?/gi,
      /\b(?:atob|FromBase64String|b64decode)\s*\(\s*["']([A-Za-z0-9+/=_-]{12,})["']\s*\)/gi,
      /Buffer\.from\s*\(\s*["']([A-Za-z0-9+/=_-]{12,})["']\s*,\s*["']base64["']\s*\)/gi,
      /powershell(?:\.exe)?[^\n]*\s-(?:enc|encodedcommand)\s+["']?([A-Za-z0-9+/=]{16,})["']?/gi
    ];
    for (var i = 0; i < explicitPatterns.length; i++) {
      var ep = explicitPatterns[i];
      while ((m = ep.exec(text)) !== null) {
        record(m[1], m.index + m[0].indexOf(m[1]), true);
      }
    }

    // 2. Standalone suspicious Base64 blobs (>= 28 chars)
    var standaloneRe = /(?:^|[\s"'`:=(])([A-Za-z0-9+/]{28,}={0,2})(?=$|[\s"'`),;\]}])/gm;
    while ((m = standaloneRe.exec(text)) !== null) {
      var tok = m[1];
      // Require mixed character classes so normal long CamelCase identifiers aren't decoded
      if (!(/[A-Z]/.test(tok) && /[a-z]/.test(tok) && (/[0-9+/=]/.test(tok) || tok.length >= 40))) continue;
      record(tok, m.index + m[0].indexOf(tok), false);
    }

    return { hits: hits, escalated: escalated };
  }

  function check(text) {
    text = String(text || "");
    var findings = [];

    RULES.forEach(function (rule) {
      if (rule.id === "typosquatting") {
        var typoHits = detectTyposquatting(text);
        if (typoHits.length) {
          findings.push({
            id: rule.id, severity: rule.severity, title: rule.title,
            why: rule.why, fix: rule.fix, hits: typoHits, weight: rule.weight
          });
        }
        return;
      }

      if (rule.id === "base64-payload") {
        var b64Res = detectBase64Payloads(text);
        if (b64Res.hits.length) {
          findings.push({
            id: rule.id,
            severity: b64Res.escalated ? "high" : rule.severity,
            title: b64Res.escalated ? "Encoded Base64 payload (contains high-risk instructions)" : rule.title,
            why: b64Res.escalated
              ? "Decoded Base64 text contains high-severity patterns (e.g. prompt injection, remote execution, or secret access)."
              : rule.why,
            fix: b64Res.escalated
              ? "Do not install. The hidden Base64 text carries high-risk instructions."
              : rule.fix,
            hits: b64Res.hits,
            weight: b64Res.escalated ? 28 : rule.weight
          });
        }
        return;
      }

      var activeHits = [];
      var negatedHits = [];
      var seen = {};

      rule.patterns.forEach(function (re) {
        var gre = makeGlobal(re);
        var m;
        while ((m = gre.exec(text)) !== null) {
          if (m[0].length === 0) { gre.lastIndex++; continue; }
          var line = lineOf(text, m.index);
          var ev = cleanEvidence(text, m.index, m[0]);
          var dedupKey = line + "|" + ev;
          if (seen[dedupKey]) continue;
          seen[dedupKey] = true;

          var neg = isSafelyNegated(text, m.index, rule.id);
          var hitObj = { line: line, evidence: ev };
          if (neg) {
            hitObj.negated = true;
            negatedHits.push(hitObj);
          } else {
            activeHits.push(hitObj);
          }
        }
      });

      if (activeHits.length) {
        findings.push({
          id: rule.id, severity: rule.severity, title: rule.title,
          why: rule.why, fix: rule.fix, hits: activeHits, weight: rule.weight
        });
      } else if (negatedHits.length) {
        findings.push({
          id: rule.id,
          severity: "low",
          title: rule.title + " (negated policy mention)",
          why: "Matched inside a prohibitive/safety clause (e.g. 'never' / 'do not'). Kept as an informational note so you can verify it is a guardrail rather than an active instruction.",
          fix: "Confirm the surrounding sentence prohibits this behavior instead of performing it.",
          hits: negatedHits,
          weight: 0,
          negated: true
        });
      }
    });

    var score = Math.min(100, findings.reduce(function (s, f) { return s + f.weight; }, 0));
    var hasHigh = findings.some(function (f) { return f.severity === "high"; });
    var verdict, advice;
    if (hasHigh || score >= 55) {
      verdict = "High risk — do not install";
      advice = "At least one high-severity pattern was found. Do not install this as-is.";
    } else if (score >= 25) {
      verdict = "Medium-high risk — fix before installing";
      advice = "No clear malice, but the configuration is unsafe. Apply the fixes, then re-check.";
    } else if (score > 0) {
      verdict = "Low risk — capability notes";
      advice = "Nothing dangerous found. Review the capability notes so you know what it can do.";
    } else if (findings.length > 0) {
      verdict = "Low risk — negated policy notes";
      advice = "Only negated safety/prohibition mentions were found. Confirm they are genuine guardrails.";
    } else {
      verdict = "No findings";
      advice = "No risky patterns matched. This is a static check, not a safety certification.";
    }
    return { score: score, verdict: verdict, advice: advice, findings: findings, version: VERSION };
  }

  function mdCode(s) {
    var safe = redact(String(s || "")).replace(/\r?\n/g, " ");
    if (safe.indexOf("`") >= 0) return "`` " + safe + " ``";
    return "`" + safe + "`";
  }

  function toMarkdown(report, options) {
    options = options || {};
    if (!report || typeof report !== "object") {
      throw new Error("toMarkdown requires a check() report object");
    }
    var generatedAt = options.generatedAt || new Date().toISOString();
    var lines = [
      "# Skill / MCP Safety Check Report",
      "",
      "- **Score:** " + report.score + " / 100",
      "- **Verdict:** " + report.verdict,
      "- **Advice:** " + report.advice,
      "- **Findings:** " + (report.findings ? report.findings.length : 0),
      "- **Checker:** Skill / MCP Safety Checker v" + (report.version || VERSION) + " (local static analysis)",
      "- **Generated:** " + generatedAt,
      "",
      "## Findings",
      ""
    ];

    if (!report.findings || report.findings.length === 0) {
      lines.push("No risky patterns matched.");
      lines.push("");
    } else {
      report.findings.forEach(function (f, idx) {
        lines.push("### " + (idx + 1) + ". [" + String(f.severity || "low").toUpperCase() + "] " + f.title + " (`" + f.id + "`)");
        lines.push("- **Why:** " + f.why);
        lines.push("- **Fix:** " + f.fix);
        lines.push("- **Evidence:**");
        (f.hits || []).forEach(function (h) {
          var item = "  - Line " + h.line + ": " + mdCode(h.evidence);
          if (h.negated) item += " _(negated policy mention)_";
          if (h.decodedPreview) {
            item += " -> Decoded preview (not executed): " + mdCode(h.decodedPreview);
            if (h.decodedMatches && h.decodedMatches.length) {
              item += " [matched: " + h.decodedMatches.join(", ") + "]";
            }
          }
          lines.push(item);
        });
        lines.push("");
      });
    }

    lines.push("> Static rule-based check — a screening aid, not a safety certification. Always review third-party skills before installing.");
    return lines.join("\n");
  }

  root.SkillSafetyChecker = {
    VERSION: VERSION,
    RULES: RULES,
    check: check,
    redact: redact,
    toMarkdown: toMarkdown,
    decodeBase64Safe: decodeBase64Safe
  };
  if (typeof module !== "undefined" && module.exports) module.exports = root.SkillSafetyChecker;
})(typeof window !== "undefined" ? window : globalThis);
