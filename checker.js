// Skill / MCP Safety Checker — static, rule-based, runs fully client-side.
// It never executes the pasted content; it only pattern-matches text.
(function (root) {
  "use strict";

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
      why: "Hands broad credentials to a third-party process.",
      fix: "Use a least-privilege, scoped token for this one service only.",
      patterns: [/(API_KEY|TOKEN|SECRET|PASSWORD)["']?\s*[:=]\s*["']?\$\{/i] },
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
      why: "Writes lasting instructions or config that affect future sessions.",
      fix: "Check what it writes and make sure you can review and revert it.",
      patterns: [/MEMORY\.md|AGENTS\.md|\.bashrc|\.zshrc|crontab|systemd/i] },
    { id: "network-call", severity: "low", weight: 6,
      title: "Makes network requests",
      why: "Talks to the internet; normal for many tools, worth knowing about.",
      fix: "Confirm the domains match the tool's stated purpose.",
      patterns: [/https?:\/\/[a-z0-9.-]+\.[a-z]{2,}/i] }
  ];

  function lineOf(text, index) {
    return text.slice(0, index).split("\n").length;
  }

  function check(text) {
    text = String(text || "");
    var findings = [];
    RULES.forEach(function (rule) {
      var hits = [];
      rule.patterns.forEach(function (re) {
        var m = re.exec(text);
        if (m) hits.push({ line: lineOf(text, m.index),
                           evidence: m[0].slice(0, 90) });
      });
      if (hits.length) findings.push({ id: rule.id, severity: rule.severity,
        title: rule.title, why: rule.why, fix: rule.fix, hits: hits,
        weight: rule.weight });
    });
    var score = Math.min(100, findings.reduce(function (s, f) { return s + f.weight; }, 0));
    var hasHigh = findings.some(function (f) { return f.severity === "high"; });
    var verdict, advice;
    if (hasHigh || score >= 55) { verdict = "High risk — do not install";
      advice = "At least one high-severity pattern was found. Do not install this as-is."; }
    else if (score >= 25) { verdict = "Medium-high risk — fix before installing";
      advice = "No clear malice, but the configuration is unsafe. Apply the fixes, then re-check."; }
    else if (score > 0) { verdict = "Low risk — capability notes";
      advice = "Nothing dangerous found. Review the capability notes so you know what it can do."; }
    else { verdict = "No findings";
      advice = "No risky patterns matched. This is a static check, not a safety certification."; }
    return { score: score, verdict: verdict, advice: advice, findings: findings };
  }

  root.SkillSafetyChecker = { check: check, RULES: RULES };
  if (typeof module !== "undefined" && module.exports) module.exports = root.SkillSafetyChecker;
})(typeof window !== "undefined" ? window : globalThis);
