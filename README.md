# Skill / MCP Safety Checker

**Check before you install.** AI agent skills and MCP servers run with your
agent's permissions — file access, shell, network. A malicious or careless one
can read your keys, exfiltrate data, or instruct your agent to hide what it's
doing. This tool screens a `SKILL.md` or MCP config in seconds and explains
every finding in plain language, with the exact line as evidence.

## What it checks

- **Prompt injection / instruction override** — "ignore previous instructions", secrecy from the user
- **Remote code execution** — `curl … | bash`, encoded payloads
- **Secret access** — `.env`, SSH keys, cloud credentials
- **Data exfiltration** — uploading local content to external endpoints
- **Approval bypass** — auto-approve / skip-confirmation instructions
- **Over-broad access** — whole-disk file-system grants
- **Supply-chain risk** — unpinned `@latest` packages, `npx -y`
- **Credential passthrough** — broad API keys handed to third-party processes
- **Destructive commands**, **hidden Unicode**, **persistence writes**, **network calls**

Each finding gets a severity, a risk score (0–100), why it matters, and a
concrete fix. The verdict distinguishes three tiers: *malicious* (do not
install), *misconfigured* (fix, then install), and *benign with capability
notes* — because calling a sloppy config "malware" is as unhelpful as missing
a real attack.

## Privacy & safety

100% client-side. The pasted text never leaves your browser and is never
executed — this is static pattern matching only. It is a screening aid, not a
safety certification.

## Run it

Open `index.html` in any browser. No build step, no dependencies, no API keys.

## Tests

```bash
node test.js   # 14 calibration tests: benign / malicious / misconfigured tiers
```

## Roadmap

- URL fetch + GitHub repo scanning
- More rule packs (browser extensions, agent plugins)
- Shareable report links and a CLI for CI checks
