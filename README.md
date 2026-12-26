# Skill / MCP Safety Checker

> 🛡️ Prefer a guided audit inside your agent? Free Skill / MCP Safety Audit on Agensi: https://www.agensi.io/skills/skill-mcp-safety-audit-free (full version: https://www.agensi.io/skills/skill-mcp-safety-audit-check-before-you-install)

> This repository is the open-source (MIT) checker; the Agensi guided audit linked above is a separate commercial product.

**Check before you install.** AI agent skills and MCP servers run with your
agent's permissions — file access, shell, network. A malicious or careless one
can read your keys, exfiltrate data, or instruct your agent to hide what it's
doing. This tool screens a `SKILL.md` or MCP config in seconds and explains
every finding in plain language, with redacted line-level evidence and a
one-click Markdown report.

## What it checks (15 rule categories)

- **Prompt injection / instruction override** — "ignore previous instructions", secrecy from the user
- **Remote code execution** — `curl … | bash`, PowerShell `iex`, piped decoded scripts
- **Secret access** — `.env`, SSH keys, cloud credentials, seed phrases
- **Data exfiltration** — uploading local content to external endpoints or webhook collectors
- **Approval bypass** — auto-approve / skip-confirmation / YOLO instructions
- **Package typosquatting** *(v1.1)* — Damerau-Levenshtein & homoglyph checks against official MCP, AI, npm, and PyPI scopes/packages (e.g. `@modelcontextprotocl/server-filesystem`, `mcp-server-githb`)
- **Base64 payload decode preview** *(v1.1)* — local, non-executing Base64/UTF-16LE decoding with redacted inline preview and secondary risk escalation when hidden payloads contain high-risk commands or injections
- **Shortened URLs & opaque redirects** *(v1.1)* — URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, etc.) and open-redirect query parameters
- **Over-broad access** — whole-disk file-system grants
- **Supply-chain risk** — unpinned `@latest` packages, `npx -y`, unpinned `uvx`/`pip`
- **Credential passthrough & hardcoded secrets** — broad API keys in env or literal credentials (automatically redacted in evidence and exports)
- **Destructive commands**, **hidden Unicode**, **persistent memory / config / startup writes**, **network calls**

Each finding gets a severity, a risk score (0–100), why it matters, and a
concrete fix. The verdict distinguishes three tiers: *malicious* (do not
install), *misconfigured* (fix, then install), and *benign with capability
notes* — because calling a sloppy config "malware" is as unhelpful as missing
a real attack.

## Privacy & safety

100% client-side, zero dependencies, no external API calls. The pasted text
never leaves your browser and is never executed — this is static pattern
matching and safe local Base64 text decoding only. Sensitive values in JSON
and env snippets are automatically redacted before display or Markdown export.
It is a screening aid, not a safety certification.

## Run it

Open `index.html` in any browser. No build step, no dependencies, no API keys.
Click **Copy Markdown report** after any check to copy a redacted GFM report
(with automatic clipboard fallback on `file://` origins).

## Tests

```bash
node test.js   # 34 tests: calibration tiers, v1.1 rules, negation safety, C01 persistence, redaction, Markdown export
```

## Changelog

### v1.1 — 2026-12-21 *(ForgeHacks December 2026 incremental release)*

Built on top of the v1.0 MVP (`6eb3268`, submitted to Arbiter prior to ForgeHacks). All items below were added during the ForgeHacks December 2026 event window:

- **3 new detection categories (12 -> 15 rules):**
  - `typosquatting`: Damerau-Levenshtein & homoglyph detection for lookalike MCP scopes and popular AI/npm/PyPI packages (`npx`, `uvx`, `pip`, JSON `args`).
  - `shortlink-redirect`: flags URL shorteners (20+ domains), open-redirect query parameters, and `curl -L` to shorteners/raw IPs.
  - `base64-payload`: pure-JS local Base64 (including PowerShell UTF-16LE) decoder with safe, redacted preview and automatic escalation to High risk when decoded text triggers high-severity rules.
- **Bug fixes & hardening:**
  - **Negation context window fix:** global multi-hit scanning + strict same-line, same-clause negation boundaries so secrecy phrasing (`do not tell the user`), cross-sentence/semicolon payloads, double negations, and decoy lines can never falsely downgrade real risks, while genuine guardrails (`Never read ~/.env`) remain low-risk policy notes.
  - **C01 persistent writes fix:** expanded `persistence` rule to cover `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `claude_desktop_config.json`, `.mcp.json`, `.bash_profile`, `$PROFILE`, `LaunchAgents`, `schtasks`, `.git/hooks/`, `.ssh/authorized_keys`, and shell append redirects (`>> ~/`).
  - **JSON redaction fix:** added `redact()` supporting double- and single-quoted JSON keys (including values containing quotes/spaces), env/YAML assignments, Bearer tokens, and standalone key prefixes while preserving safe `${VAR}` placeholders.
- **Markdown report export:** added `toMarkdown()` and one-click **Copy Markdown report** button in `index.html` with `file://` fallback and manual-copy recovery.
- **UI & resilience polish:** added narrow-screen responsive layout, explicit empty-input & error states (including oversized-input guard), Clear button, decoded preview cards, and a v1.1 demo preset.
- **Tests:** expanded `test.js` from 14 to 34 automated tests.

### v1.0 — 2026-12-20 *(Initial MVP)*

- Initial release (`6eb3268`): 12 risk rules, 0–100 score, 3-tier calibration, line-level evidence UI, and 14 calibration tests.

## Roadmap

- URL fetch + GitHub repo scanning
- More rule packs (browser extensions, agent plugins)
- Shareable report links and a CLI for CI checks
