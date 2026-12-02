# AgentGuard CLI

**Zero-dependency MCP Security Auditor & AI Agent Cost Guardrail CLI for Python 3.10+.**

Stop leaked LLM API keys, unpinned `npx -y` MCP supply-chain risks, unbounded `while True` agent loops, and bloated always-on `AGENTS.md` prompt files — **100% locally in under 1 second**, with zero `pip install` bloat and zero telemetry.

[![Get Pro Pack ($49)](https://img.shields.io/badge/AgentGuard_Pro-$49_One--Time-7c3aed?style=for-the-badge)](https://www.creem.io/product/prod_6MfZhNyumdZFCLoiIuEeQO)
[![Get Starter ($19)](https://img.shields.io/badge/Starter-$19_One--Time-0ea5e9?style=for-the-badge)](https://www.creem.io/product/prod_7DfRPSmdvr5kido48zfqdB)
[![Get Team ($99)](https://img.shields.io/badge/Team_Pack-$99_One--Time-10b981?style=for-the-badge)](https://www.creem.io/product/prod_IfBFl2DN89u61iWZFZjmd)

---

## 10-Second Quickstart

Requires only **Python 3.10+** (standard library only — nothing to install).

```bash
# 1. Audit any repository for API key leaks, MCP misconfigs, and runaway LLM loops
python agentguard.py audit .

# 2. Export a polished dark-mode HTML or Markdown report (and fail CI on High/Critical)
python agentguard.py audit . --format html --out agentguard-report.html --fail-on high

# 3. Forecast monthly LLM API spend & 70/30 hybrid routing savings
python agentguard.py budget-check \
  --model claude-sonnet-4 \
  --input-tokens 8000 \
  --output-tokens 1500 \
  --calls-per-day 80 \
  --monthly-cap 200

# 4. Pack repo context under a strict token budget (auto-excludes files with secrets)
python agentguard.py pack . --max-tokens 32000 --out context-pack.md

# 5. Generate a .agentguard.json policy file
python agentguard.py init-guardrail . --monthly-cap 200
```

---

## Real Terminal Audit Output

```text
========================================================================
  AgentGuard CLI v1.0.0 — AI Cost & MCP Security Audit Report
========================================================================
  Target       : /workspace/my-ai-agent
  Files Scanned: 38 (MCP configs: 2)
  Health Score : 26/100  [Grade F]
  Findings     : 5 total (Critical: 2, High: 2, Medium: 1, Low: 0)
  Prompt Cache : ~4,820 tokens (est. $43.38/mo @ 100 calls/day Sonnet)
------------------------------------------------------------------------
  01. [CRITICAL] MCP-004 — Hardcoded Secret in MCP Env 'filesystem.OPENAI_API_KEY'
      Location : .cursor/mcp.json:1
      Evidence : OPENAI_API_KEY=sk-pro...mnop
      Fix      : Reference host environment variables (${ENV_VAR}) instead of committing plaintext secrets.
  02. [HIGH    ] MCP-003 — Over-Privileged MCP Command/Scope in 'filesystem'
      Location : .cursor/mcp.json:1
      Evidence : npx -y @modelcontextprotocol/server-filesystem /
      Fix      : Scope MCP server paths strictly to the project workspace and avoid root/sudo execution.
  03. [HIGH    ] COST-001 — Unbounded Agent Loop Calling LLM Without Iteration/Budget Cap
      Location : agent/worker.py:42
      Evidence : while True:
      Fix      : Enforce explicit max_steps / max_cost_usd circuit-breakers around every agent loop.
  04. [MEDIUM  ] MCP-002 — Unpinned npx Package in MCP Server 'filesystem'
      Location : .cursor/mcp.json:1
      Evidence : npx -y @modelcontextprotocol/server-filesystem /
      Fix      : Pin an explicit package version (e.g., pkg@1.2.3) to prevent supply-chain drift.
========================================================================
```

---

## Free Open Core vs. Commercial Packs (One-Time Payment · No Subscriptions)

The core `agentguard.py` CLI in this public repository is open-source under the **MIT License** for personal and evaluation use. Upgrade to a **Commercial Pack** on Creem.io to unlock production CI/CD gates, Git pre-commit blockers, extended AI/RCE secret rules, multi-repo executive dashboards, and commercial/client licensing:

| Feature | Free Open Core (MIT) | Starter (**$19**) | Pro (**$49 · Popular**) | Team (**$99**) |
| :--- | :---: | :---: | :---: | :---: |
| Core CLI (`audit`, `budget-check`, `pack`, `init-guardrail`) | ✅ | ✅ | ✅ | ✅ |
| Terminal, Markdown, JSON & HTML Reports | ✅ | ✅ | ✅ | ✅ |
| Commercial & Private Repository License | Personal / OSS only | 1 Commercial Repo | **Unlimited Repos & Client Audits** | **Org-Wide (Up to 10 Seats)** |
| **Pro Pack**: GitHub Actions Blocking CI (`agentguard-ci.yml`) | — | — | ✅ | ✅ |
| **Pro Pack**: Git Pre-Commit Blocker (`pre_commit_agentguard.py`) | — | — | ✅ | ✅ |
| **Pro Pack**: Extended Rules (`custom_rules.json`: HF, Groq, Polar, Slack, `pickle`/`torch.load`, `eval`) | — | — | ✅ | ✅ |
| **Pro Pack**: 3 Production `AGENTS.md` Security Guardrail Templates | — | — | ✅ | ✅ |
| **Team Pack**: Multi-Repo Batch Auditor (`batch_audit.py` -> Executive HTML + CSV) | — | — | — | ✅ |
| **Team Pack**: Organization AI & MCP Governance Policy (`org_security_policy.md`) | — | — | — | ✅ |
| 12 Months of Rule-Pack Updates & Priority Support | — | — | ✅ | ✅ |
| **Instant Download (Creem.io)** | `git clone` | **[Buy Starter — $19](https://www.creem.io/product/prod_7DfRPSmdvr5kido48zfqdB)** | **[Buy Pro — $49](https://www.creem.io/product/prod_6MfZhNyumdZFCLoiIuEeQO)** | **[Buy Team — $99](https://www.creem.io/product/prod_IfBFl2DN89u61iWZFZjmd)** |

---

## What It Audits Out of the Box

1. **AI & Cloud Secret Leaks (`SEC-001` – `SEC-006`)**: OpenAI, Anthropic, Google Gemini, GitHub PAT, AWS Access Keys, and Stripe live keys (with auto-redacted terminal output).
2. **MCP Security & Supply Chain (`MCP-001` – `MCP-004`)**: Invalid JSON, unpinned `npx -y` servers, over-privileged root/`sudo`/`rm -rf` mounts, and plaintext secrets inside `env` blocks.
3. **Runaway LLM Cost Footguns (`COST-001` – `COST-003`)**: Unbounded `while True` loops calling LLM SDKs without step/budget guards, missing `max_tokens`, and missing timeouts.
4. **Prompt Bloat Estimator (`PROMPT-001`)**: Measures always-on instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`) in tokens and estimates monthly spend.
5. **Pro Extended Rules (`PRO-SEC-101..106`, `PRO-AI-201..202`)**: HuggingFace, Groq, Perplexity, Slack, Polar.sh, OpenRouter keys, plus unsafe `pickle`/`torch.load` deserialization and dynamic `eval()`/`exec()` RCE checks.

---

## Live Cloud APIs & MCP Tools (Apify Store)

Looking for hosted, zero-proxy cloud APIs & MCP tools for AI search visibility and B2B lead intelligence? Try our 3 Pay-Per-Event Actors on Apify Store (accessible via REST API, n8n/Clay, or `https://mcp.apify.com`):

| Cloud Actor | What It Does | Pricing (PPE) |
| :--- | :--- | :--- |
| **[GEO & AI Search Readiness Auditor](https://apify.com/outstanding_people_bgp/geo-ai-readiness-auditor)** | 0–100 GEO/AEO/SEO score, 12 AI crawlers `robots.txt` check, SPA empty-shell detector, auto-generated `llms.txt` & JSON-LD patches | `$0.04` / site |
| **[Website Tech Stack, Emails & Contacts Enricher](https://apify.com/outstanding_people_bgp/domain-tech-contact-enricher)** | 6-in-1 BuiltWith alternative: 113+ tech stacks, public business emails, socials, Cloudflare DoH MX/SPF/DMARC/TXT SaaS, SSL & ATS detection | `$0.025–$0.040` / domain |
| **[ATS Jobs & Hiring Signals API](https://apify.com/outstanding_people_bgp/ats-jobs-hiring-signals-api)** | Official public JSON APIs for Greenhouse, Lever, Ashby, SmartRecruiters & Workable with salary bands & AI/Security/Sales hiring velocity | `$0.015` / board + `$0.0015` / job |

---

## Privacy, Legal & Support

- **Product Website**: [https://hengfudev.xyz/](https://hengfudev.xyz/)
- **100% Local & Offline**: AgentGuard never transmits code, secrets, or telemetry over the network.
- **Merchant of Record**: Payments, global VAT/sales tax invoices, and instant ZIP downloads are securely handled by **Creem.io**.
- **Legal Policies**: [Terms of Service](https://hengfudev.xyz/terms.html) · [Privacy Policy](https://hengfudev.xyz/privacy.html) · [14-Day Refund Policy](https://hengfudev.xyz/refund.html)
- **Support & Licensing Inquiries**: [support@hengfudev.xyz](mailto:support@hengfudev.xyz)
