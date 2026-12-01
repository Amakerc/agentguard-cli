#!/usr/bin/env python3
"""
AgentGuard CLI — MCP & AI Agent Cost/ROI Guardrail + Automated Repo Audit Toolkit.

Zero-dependency Python 3.10+ developer CLI designed to:
  1. Audit repositories for hardcoded AI/Cloud API key leaks (redacted output).
  2. Audit MCP (Model Context Protocol) config files for risky commands, unpinned
     npx packages, and leaked env secrets.
  3. Detect AI agent cost & runaway-loop anti-patterns (unbounded loops around
     LLM calls, missing max_tokens / timeout guardrails).
  4. Estimate context/prompt token footprint & monthly AI spend vs. budget cap.
  5. Export Terminal, Markdown, JSON, or self-contained HTML audit reports for CI.

Usage:
  python agentguard.py audit .
  python agentguard.py audit . --format markdown --out audit-report.md
  python agentguard.py audit . --format html --out audit-report.html --fail-on high
  python agentguard.py budget-check --model claude-sonnet-4 --input-tokens 8000 --output-tokens 1500 --calls-per-day 80 --monthly-cap 200
  python agentguard.py init-guardrail .
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import html as html_lib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "1.0.0"

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "target",
    "vendor",
    ".idea",
}

TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg",
    ".md", ".txt", ".sh", ".ps1", ".go", ".rs", ".java", ".rb",
}

CODE_EXTENSIONS = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs"}

MCP_CONFIG_NAMES = {
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
}

PROMPT_DOC_NAMES = {
    "agents.md",
    "claude.md",
    ".cursorrules",
    "copilot-instructions.md",
    "system_prompt.md",
    "prompt.md",
}

# Secret patterns: (rule_id, severity, title, regex)
SECRET_PATTERNS: List[Tuple[str, str, str, re.Pattern[str]]] = [
    ("SEC-001", "critical", "OpenAI API Key Exposed", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("SEC-002", "critical", "Anthropic API Key Exposed", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("SEC-003", "high", "Google AI / Gemini API Key Exposed", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("SEC-004", "critical", "GitHub Personal Access Token Exposed", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("SEC-005", "critical", "AWS Access Key ID Exposed", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC-006", "critical", "Stripe Live Secret Key Exposed", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
]

# Placeholder markers to reduce false positives in docs/tests
SAFE_PLACEHOLDER_HINTS = (
    "example", "placeholder", "your_api_key", "your-api-key", "xxx", "dummy", "test_key", "fake", "sample", "redact"
)

# 2026 reference pricing ($ per 1M tokens: input, output)
MODEL_PRICING_PER_1M: Dict[str, Tuple[float, float]] = {
    "claude-opus-4": (15.0, 75.0),
    "claude-sonnet-4": (3.0, 15.0),
    "claude-haiku-3.5": (0.80, 4.0),
    "gpt-4o": (2.50, 10.0),
    "gpt-4o-mini": (0.15, 0.60),
    "o3-mini": (1.10, 4.40),
    "gemini-2.5-pro": (1.25, 10.0),
    "gemini-2.5-flash": (0.15, 0.60),
    "deepseek-r1": (0.55, 2.19),
    "deepseek-v3": (0.27, 1.10),
}

SEVERITY_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclasses.dataclass
class Finding:
    rule_id: str
    category: str  # secret | mcp | cost_guardrail | prompt_bloat
    severity: str  # critical | high | medium | low | info
    title: str
    file: str
    line: int
    evidence: str
    recommendation: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def redact_secret(raw: str) -> str:
    if len(raw) <= 10:
        return "***REDACTED***"
    return f"{raw[:6]}...{raw[-4:]}"


def is_probably_binary(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            chunk = f.read(1024)
        return b"\x00" in chunk
    except OSError:
        return True


def iter_repo_files(root: Path, max_file_bytes: int = 512_000) -> List[Path]:
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            lower = fname.lower()
            ext = fpath.suffix.lower()
            if ext not in TEXT_EXTENSIONS and lower not in MCP_CONFIG_NAMES and lower not in PROMPT_DOC_NAMES and not lower.startswith(".env"):
                continue
            try:
                if fpath.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            if is_probably_binary(fpath):
                continue
            files.append(fpath)
    return files


def load_custom_rules(
    rules_path: Optional[Path],
) -> Tuple[List[Tuple[str, str, str, re.Pattern[str], str]], List[Dict[str, Any]]]:
    """Load extended Pro/Team secret and dangerous-code rules from custom_rules.json."""
    extra_secrets: List[Tuple[str, str, str, re.Pattern[str], str]] = []
    extra_code: List[Dict[str, Any]] = []
    if not rules_path or not rules_path.exists():
        return extra_secrets, extra_code
    try:
        data = json.loads(rules_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return extra_secrets, extra_code

    for item in data.get("extra_secret_patterns") or []:
        if not isinstance(item, dict) or not item.get("regex"):
            continue
        try:
            compiled = re.compile(str(item["regex"]))
        except re.error:
            continue
        extra_secrets.append(
            (
                str(item.get("rule_id", "PRO-SEC")),
                str(item.get("severity", "high")).lower(),
                str(item.get("title", "Custom Secret Exposed")),
                compiled,
                str(item.get("recommendation", "Move credential to environment variable and rotate immediately.")),
            )
        )

    for item in data.get("dangerous_code_patterns") or []:
        if not isinstance(item, dict) or not item.get("regex"):
            continue
        try:
            compiled = re.compile(str(item["regex"]))
        except re.error:
            continue
        extra_code.append(
            {
                "rule_id": str(item.get("rule_id", "PRO-AI")),
                "severity": str(item.get("severity", "high")).lower(),
                "title": str(item.get("title", "Dangerous AI Code Pattern")),
                "pattern": compiled,
                "safe_hint": str(item.get("safe_hint", "")),
                "recommendation": str(item.get("recommendation", "Review and sandbox this operation.")),
            }
        )
    return extra_secrets, extra_code


def scan_secrets(
    rel_path: str,
    lines: List[str],
    extra_secrets: Optional[List[Tuple[str, str, str, re.Pattern[str], str]]] = None,
) -> List[Finding]:
    findings: List[Finding] = []
    for idx, line in enumerate(lines, start=1):
        lower_line = line.lower()
        if any(hint in lower_line for hint in SAFE_PLACEHOLDER_HINTS):
            continue
        for rule_id, severity, title, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category="secret",
                        severity=severity,
                        title=title,
                        file=rel_path,
                        line=idx,
                        evidence=f"Detected credential token: {redact_secret(match.group(0))}",
                        recommendation="Move credential to environment variable / secret manager and rotate the exposed key immediately.",
                    )
                )
        for rule_id, severity, title, pattern, rec in (extra_secrets or []):
            for match in pattern.finditer(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category="secret",
                        severity=severity,
                        title=title,
                        file=rel_path,
                        line=idx,
                        evidence=f"Detected credential token: {redact_secret(match.group(0))}",
                        recommendation=rec,
                    )
                )
    return findings


def scan_custom_code_patterns(
    rel_path: str,
    lines: List[str],
    extra_code: Optional[List[Dict[str, Any]]] = None,
) -> List[Finding]:
    findings: List[Finding] = []
    if not extra_code:
        return findings
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("- **"):
            continue
        for rule in extra_code:
            safe_hint = rule.get("safe_hint", "")
            if safe_hint and safe_hint in line:
                continue
            match = rule["pattern"].search(line)
            if match:
                # Avoid false positives on backtick-quoted doc examples inside string templates
                before = line[: match.start()]
                if before.count("`") % 2 == 1:
                    continue
                findings.append(
                    Finding(
                        rule_id=rule["rule_id"],
                        category="ai_security",
                        severity=rule["severity"],
                        title=rule["title"],
                        file=rel_path,
                        line=idx,
                        evidence=stripped[:120],
                        recommendation=rule["recommendation"],
                    )
                )
    return findings


def scan_mcp_config(rel_path: str, text: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        findings.append(
            Finding(
                rule_id="MCP-001",
                category="mcp",
                severity="high",
                title="Invalid MCP JSON Configuration",
                file=rel_path,
                line=exc.lineno or 1,
                evidence=f"JSON parse error: {exc.msg}",
                recommendation="Fix syntax errors so MCP clients can load servers deterministically.",
            )
        )
        return findings

    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return findings

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", ""))
        args = cfg.get("args", [])
        args_str = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)
        combined = f"{cmd} {args_str}".strip()

        # Unpinned npx -y supply-chain risk
        if "npx" in cmd.lower() and "-y" in args_str:
            has_pinned_version = bool(re.search(r"@\d+\.\d+", args_str))
            if not has_pinned_version:
                findings.append(
                    Finding(
                        rule_id="MCP-002",
                        category="mcp",
                        severity="medium",
                        title=f"Unpinned npx Package in MCP Server '{name}'",
                        file=rel_path,
                        line=1,
                        evidence=combined[:120],
                        recommendation="Pin an explicit package version (e.g., pkg@1.2.3) to prevent supply-chain drift or malicious auto-updates.",
                    )
                )

        # Overly broad filesystem or destructive shell access
        if re.search(r"(^|\s)(/|C:\\|sudo|rm\s+-rf)(\s|$)", combined, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="MCP-003",
                    category="mcp",
                    severity="high",
                    title=f"Over-Privileged MCP Command/Scope in '{name}'",
                    file=rel_path,
                    line=1,
                    evidence=combined[:120],
                    recommendation="Scope MCP server paths strictly to the project workspace and avoid root/sudo execution.",
                )
            )

        # Inline secrets in env block
        env_block = cfg.get("env")
        if isinstance(env_block, dict):
            for env_k, env_v in env_block.items():
                val_s = str(env_v or "").strip()
                if any(tok in env_k.upper() for tok in ("KEY", "TOKEN", "SECRET", "PASSWORD")):
                    if val_s and not val_s.startswith("${") and not any(h in val_s.lower() for h in SAFE_PLACEHOLDER_HINTS):
                        findings.append(
                            Finding(
                                rule_id="MCP-004",
                                category="mcp",
                                severity="critical",
                                title=f"Hardcoded Secret in MCP Env '{name}.{env_k}'",
                                file=rel_path,
                                line=1,
                                evidence=f"{env_k}={redact_secret(val_s)}",
                                recommendation="Reference host environment variables (e.g., ${ENV_VAR}) instead of committing plaintext secrets.",
                            )
                        )

    return findings


def scan_ai_cost_guardrails(rel_path: str, lines: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    full_text = "\n".join(lines)

    uses_llm = bool(
        re.search(
            r"\b(openai|anthropic|google\.genai|litellm|langchain|chat\.completions\.create|messages\.create|generate_content)\b",
            full_text,
            re.IGNORECASE,
        )
    )
    if not uses_llm:
        return findings

    # Check 1: Unbounded while True loop near LLM invocation
    for idx, line in enumerate(lines, start=1):
        if re.search(r"\bwhile\s*\(?\s*(?:True|true|1)\s*\)?\s*[:{]", line):
            window = "\n".join(lines[idx - 1 : min(len(lines), idx + 35)])
            if re.search(r"(completions\.create|messages\.create|generate_content|invoke\(|acompletion|completion\()", window):
                has_cap = bool(re.search(r"(max_iter|max_turns|max_steps|max_retries|budget|cost_limit)", window, re.IGNORECASE))
                if not has_cap:
                    findings.append(
                        Finding(
                            rule_id="COST-001",
                            category="cost_guardrail",
                            severity="high",
                            title="Unbounded Agent Loop Calling LLM Without Iteration/Budget Cap",
                            file=rel_path,
                            line=idx,
                            evidence=line.strip()[:120],
                            recommendation="Enforce explicit max_steps / max_cost_usd circuit-breakers around every agent loop to prevent runaway API bills.",
                        )
                    )

    # Check 2: LLM API call missing max_tokens / max_output_tokens
    for idx, line in enumerate(lines, start=1):
        if re.search(r"(chat\.completions\.create|messages\.create|generate_content)\s*\(", line):
            window = "\n".join(lines[idx - 1 : min(len(lines), idx + 15)])
            if not re.search(r"(max_tokens|max_completion_tokens|max_output_tokens)", window):
                findings.append(
                    Finding(
                        rule_id="COST-002",
                        category="cost_guardrail",
                        severity="medium",
                        title="LLM Call Missing Explicit Output Token Cap",
                        file=rel_path,
                        line=idx,
                        evidence=line.strip()[:120],
                        recommendation="Set max_tokens / max_output_tokens explicitly to prevent unexpectedly long completions from spiking costs.",
                    )
                )
            if not re.search(r"\btimeout\b", window):
                findings.append(
                    Finding(
                        rule_id="COST-003",
                        category="cost_guardrail",
                        severity="low",
                        title="LLM Call Missing Explicit Request Timeout",
                        file=rel_path,
                        line=idx,
                        evidence=line.strip()[:120],
                        recommendation="Configure request timeout (e.g., timeout=30) so hung calls do not pile up concurrent retries.",
                    )
                )

    return findings


def audit_repository(
    root: Path,
    monthly_budget_usd: float = 200.0,
    rules_path: Optional[Path] = None,
) -> Dict[str, Any]:
    root = root.resolve()
    files = iter_repo_files(root)
    extra_secrets, extra_code = load_custom_rules(rules_path)
    findings: List[Finding] = []
    prompt_tokens_total = 0
    prompt_files: List[Dict[str, Any]] = []
    mcp_files_scanned = 0

    for fpath in files:
        rel_path = fpath.relative_to(root).as_posix()
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()

        # Skip auditing agentguard's own pattern definitions or custom_rules.json regex definitions
        is_rule_def = fpath.name in ("agentguard.py", "custom_rules.json")
        if not is_rule_def:
            findings.extend(scan_secrets(rel_path, lines, extra_secrets))

        if fpath.name.lower() in MCP_CONFIG_NAMES or "/.cursor/mcp.json" in ("/" + rel_path.lower()):
            mcp_files_scanned += 1
            findings.extend(scan_mcp_config(rel_path, text))

        if fpath.suffix.lower() in CODE_EXTENSIONS and not is_rule_def:
            findings.extend(scan_ai_cost_guardrails(rel_path, lines))
            findings.extend(scan_custom_code_patterns(rel_path, lines, extra_code))

        if fpath.name.lower() in PROMPT_DOC_NAMES or "prompt" in fpath.name.lower():
            est_tokens = max(1, len(text) // 4)
            prompt_tokens_total += est_tokens
            prompt_files.append({"file": rel_path, "est_tokens": est_tokens})
            if est_tokens > 4000:
                findings.append(
                    Finding(
                        rule_id="PROMPT-001",
                        category="prompt_bloat",
                        severity="medium",
                        title=f"Large Always-On Prompt / Context File (~{est_tokens:,} tokens)",
                        file=rel_path,
                        line=1,
                        evidence=f"Estimated {est_tokens:,} tokens loaded per turn",
                        recommendation="Split into modular on-demand skills/docs or trim redundant rules to cut per-turn input token spend by 40-70%.",
                    )
                )

    # Sort findings by severity descending
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line))

    penalty = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    # Estimate monthly cost of always-on prompt context at 100 calls/day on Sonnet-class model ($3/1M input)
    projected_context_cost_usd = round((prompt_tokens_total * 100 * 30 / 1_000_000) * 3.0, 2)

    severity_counts = {lvl: 0 for lvl in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    return {
        "tool": f"AgentGuard CLI v{VERSION}",
        "audited_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "target": str(root),
        "files_scanned": len(files),
        "mcp_configs_scanned": mcp_files_scanned,
        "score": score,
        "grade": grade,
        "monthly_budget_usd": monthly_budget_usd,
        "prompt_footprint": {
            "files": prompt_files,
            "total_estimated_tokens": prompt_tokens_total,
            "projected_monthly_context_cost_usd": projected_context_cost_usd,
        },
        "severity_counts": severity_counts,
        "findings_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }


def render_terminal(report: Dict[str, Any]) -> str:
    sc = report["severity_counts"]
    lines = [
        "=" * 72,
        f"  AgentGuard CLI v{VERSION} — AI Cost & MCP Security Audit Report",
        "=" * 72,
        f"  Target       : {report['target']}",
        f"  Files Scanned: {report['files_scanned']} (MCP configs: {report['mcp_configs_scanned']})",
        f"  Health Score : {report['score']}/100  [Grade {report['grade']}]",
        f"  Findings     : {report['findings_count']} total "
        f"(Critical: {sc['critical']}, High: {sc['high']}, Medium: {sc['medium']}, Low: {sc['low']})",
        f"  Prompt Cache : ~{report['prompt_footprint']['total_estimated_tokens']:,} tokens "
        f"(est. ${report['prompt_footprint']['projected_monthly_context_cost_usd']:.2f}/mo @ 100 calls/day Sonnet)",
        "-" * 72,
    ]
    if not report["findings"]:
        lines.append("  [PASS] Zero critical/high security or AI cost guardrail issues detected.")
    else:
        for idx, f in enumerate(report["findings"], start=1):
            lines.append(
                f"  {idx:02d}. [{f['severity'].upper():8s}] {f['rule_id']} — {f['title']}"
            )
            lines.append(f"      Location : {f['file']}:{f['line']}")
            lines.append(f"      Evidence : {f['evidence']}")
            lines.append(f"      Fix      : {f['recommendation']}")
    lines.append("=" * 72)
    return "\n".join(lines)


def render_markdown(report: Dict[str, Any]) -> str:
    sc = report["severity_counts"]
    md = [
        f"# AgentGuard Audit Report — Grade `{report['grade']}` ({report['score']}/100)",
        "",
        f"- **Target**: `{report['target']}`",
        f"- **Audited At**: `{report['audited_at']}`",
        f"- **Files Scanned**: {report['files_scanned']} (MCP Configs: {report['mcp_configs_scanned']})",
        f"- **Findings**: {report['findings_count']} "
        f"(Critical: **{sc['critical']}**, High: **{sc['high']}**, Medium: **{sc['medium']}**, Low: **{sc['low']}**)",
        f"- **Prompt Token Footprint**: ~{report['prompt_footprint']['total_estimated_tokens']:,} tokens "
        f"(~${report['prompt_footprint']['projected_monthly_context_cost_usd']:.2f}/month @ 100 calls/day)",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        md.append("> No security or AI cost guardrail issues detected.")
    else:
        md.append("| Severity | Rule | Location | Issue | Recommendation |")
        md.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in report["findings"]:
            md.append(
                f"| **{f['severity'].upper()}** | `{f['rule_id']}` | `{f['file']}:{f['line']}` | {f['title']} | {f['recommendation']} |"
            )
    return "\n".join(md) + "\n"


def render_html(report: Dict[str, Any]) -> str:
    sc = report["severity_counts"]
    rows_html = ""
    if not report["findings"]:
        rows_html = '<tr><td colspan="5" style="text-align:center;color:#34d399;padding:24px;">All checks passed — zero issues detected.</td></tr>'
    else:
        for f in report["findings"]:
            sev = html_lib.escape(f["severity"])
            rows_html += (
                f"<tr>"
                f"<td><span class='sev sev-{sev}'>{sev.upper()}</span></td>"
                f"<td class='mono'>{html_lib.escape(f['rule_id'])}</td>"
                f"<td class='mono'>{html_lib.escape(f['file'])}:{f['line']}</td>"
                f"<td><strong>{html_lib.escape(f['title'])}</strong><div class='ev'>{html_lib.escape(f['evidence'])}</div></td>"
                f"<td>{html_lib.escape(f['recommendation'])}</td>"
                f"</tr>"
            )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>AgentGuard Audit Report — Grade {html_lib.escape(report['grade'])}</title>
<style>
  body {{ background:#0b1120; color:#e2e8f0; font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif; margin:0; padding:32px; }}
  .wrap {{ max-width:1100px; margin:0 auto; }}
  .card {{ background:#111827; border:1px solid #26344d; border-radius:12px; padding:22px; margin-bottom:20px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-top:16px; }}
  .kpi {{ background:#182235; padding:14px; border-radius:8px; border:1px solid #26344d; }}
  .kpi .val {{ font-size:24px; font-weight:800; font-family:monospace; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid #26344d; vertical-align:top; }}
  th {{ color:#94a3b8; font-size:11px; text-transform:uppercase; }}
  .mono {{ font-family:monospace; font-size:12px; }}
  .ev {{ color:#94a3b8; font-size:11.5px; margin-top:4px; font-family:monospace; }}
  .sev {{ padding:2px 8px; border-radius:99px; font-size:11px; font-weight:700; }}
  .sev-critical {{ background:rgba(244,63,94,.2); color:#fb7185; }}
  .sev-high {{ background:rgba(245,158,11,.2); color:#fbbf24; }}
  .sev-medium {{ background:rgba(34,211,238,.18); color:#22d3ee; }}
  .sev-low {{ background:rgba(148,163,184,.2); color:#cbd5e1; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1 style="margin:0;">AgentGuard AI Cost & MCP Security Audit</h1>
    <div style="color:#94a3b8;margin-top:6px;">Target: <code>{html_lib.escape(report['target'])}</code> · Generated {html_lib.escape(report['audited_at'])}</div>
    <div class="kpis">
      <div class="kpi"><div>Health Score</div><div class="val">{report['score']}/100 ({html_lib.escape(report['grade'])})</div></div>
      <div class="kpi"><div>Files Scanned</div><div class="val">{report['files_scanned']}</div></div>
      <div class="kpi"><div>Critical / High</div><div class="val" style="color:#fb7185;">{sc['critical']} / {sc['high']}</div></div>
      <div class="kpi"><div>Prompt Tokens</div><div class="val">{report['prompt_footprint']['total_estimated_tokens']:,}</div></div>
    </div>
  </div>
  <div class="card">
    <h2 style="margin-top:0;">Findings ({report['findings_count']})</h2>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Issue & Evidence</th><th>Recommendation</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</div>
</body>
</html>
"""


def run_budget_check(args: argparse.Namespace) -> int:
    model = args.model.lower()
    if model not in MODEL_PRICING_PER_1M:
        print(f"Unknown model '{model}'. Supported: {', '.join(sorted(MODEL_PRICING_PER_1M))}", file=sys.stderr)
        return 2

    in_rate, out_rate = MODEL_PRICING_PER_1M[model]
    cost_per_call = (args.input_tokens * in_rate + args.output_tokens * out_rate) / 1_000_000
    daily_cost = cost_per_call * args.calls_per_day
    monthly_cost = daily_cost * 30
    over_cap = monthly_cost > args.monthly_cap

    # Recommend cheapest fast fallback for 70% routine calls
    flash_in, flash_out = MODEL_PRICING_PER_1M["gemini-2.5-flash"]
    routed_cost_per_call = 0.30 * cost_per_call + 0.70 * ((args.input_tokens * flash_in + args.output_tokens * flash_out) / 1_000_000)
    routed_monthly = routed_cost_per_call * args.calls_per_day * 30
    savings_usd = max(0.0, monthly_cost - routed_monthly)

    result = {
        "model": model,
        "cost_per_call_usd": round(cost_per_call, 5),
        "daily_cost_usd": round(daily_cost, 2),
        "monthly_cost_usd": round(monthly_cost, 2),
        "monthly_cap_usd": args.monthly_cap,
        "status": "OVER_BUDGET" if over_cap else "WITHIN_BUDGET",
        "hybrid_routing_30_70_monthly_usd": round(routed_monthly, 2),
        "estimated_monthly_savings_usd": round(savings_usd, 2),
    }

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("=" * 64)
        print(f"  AgentGuard Budget Forecaster — {model}")
        print("=" * 64)
        print(f"  Cost / Call   : ${cost_per_call:.5f} ({args.input_tokens:,} in / {args.output_tokens:,} out)")
        print(f"  Daily Spend   : ${daily_cost:.2f} ({args.calls_per_day} calls/day)")
        print(f"  Monthly Spend : ${monthly_cost:.2f}  [Cap: ${args.monthly_cap:.2f}] -> {result['status']}")
        print(f"  70/30 Routing : ${routed_monthly:.2f}/mo (Save ~${savings_usd:.2f}/mo by routing routine turns to Flash)")
        print("=" * 64)

    return 1 if over_cap and args.strict else 0


def run_pack(args: argparse.Namespace) -> int:
    """Pack repository context into a single LLM-ready Markdown file within a token budget."""
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"[AgentGuard] Error: path not found: {root}", file=sys.stderr)
        return 2

    files = iter_repo_files(root)
    # Prioritize README/docs/config first, then source files, smallest first for dense signal
    def _priority(p: Path) -> Tuple[int, int, str]:
        name = p.name.lower()
        rel = p.relative_to(root).as_posix()
        if name in ("readme.md", "agents.md", "claude.md", "pyproject.toml", "package.json"):
            rank = 0
        elif p.suffix.lower() in (".py", ".ts", ".tsx", ".js", ".go", ".rs"):
            rank = 1
        elif p.suffix.lower() in (".json", ".yaml", ".yml", ".toml", ".md"):
            rank = 2
        else:
            rank = 3
        try:
            size = p.stat().st_size
        except OSError:
            size = 999_999
        return (rank, size, rel)

    files.sort(key=_priority)

    budget_tokens = max(500, int(args.max_tokens))
    used_tokens = 0
    included: List[Dict[str, Any]] = []
    skipped_secret = 0
    chunks: List[str] = [
        f"# AgentGuard Context Pack — `{root.name}`",
        "",
        f"- Generated: `{datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')}`",
        f"- Token Budget: `{budget_tokens:,}`",
        "",
    ]

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        # Never pack files containing live secrets
        if fpath.name != "agentguard.py" and scan_secrets(rel, text.splitlines()):
            skipped_secret += 1
            continue
        est_tokens = max(1, len(text) // 4)
        if used_tokens + est_tokens > budget_tokens:
            continue
        lang = fpath.suffix.lstrip(".").lower() or "text"
        chunks.append(f"## `{rel}` (~{est_tokens:,} tokens)\n\n```{lang}\n{text.rstrip()}\n```\n")
        used_tokens += est_tokens
        included.append({"file": rel, "est_tokens": est_tokens})

    bundle = "\n".join(chunks)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(bundle, encoding="utf-8")
        print(
            f"[AgentGuard] Packed {len(included)} files (~{used_tokens:,}/{budget_tokens:,} tokens) -> {out_path}"
            + (f" (excluded {skipped_secret} file(s) with secret hits)" if skipped_secret else "")
        )
    else:
        print(bundle)
    return 0


def run_init_guardrail(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    policy_path = target / ".agentguard.json"
    policy = {
        "version": VERSION,
        "monthly_budget_usd": args.monthly_cap,
        "fail_on_severity": "high",
        "require_mcp_version_pinning": True,
        "max_always_on_prompt_tokens": 4000,
        "recommended_routing": {
            "planning_and_complex_code": "claude-sonnet-4",
            "routine_classification_and_extraction": "gemini-2.5-flash",
        },
    }
    if args.dry_run:
        print(json.dumps(policy, indent=2))
        return 0
    policy_path.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    print(f"[AgentGuard] Created guardrail policy: {policy_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="AgentGuard CLI — MCP & AI Agent Cost/ROI Guardrail + Automated Repo Audit Toolkit",
    )
    parser.add_argument("--version", action="version", version=f"AgentGuard CLI {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Scan a repository for API key leaks, MCP security issues, and AI cost risks")
    p_audit.add_argument("path", nargs="?", default=".", help="Repository path to audit (default: current directory)")
    p_audit.add_argument("--format", choices=["terminal", "markdown", "json", "html"], default="terminal")
    p_audit.add_argument("--out", default="", help="Optional file path to write the rendered report")
    p_audit.add_argument("--budget", type=float, default=200.0, help="Monthly AI budget reference in USD (default: 200)")
    p_audit.add_argument("--rules", default="", help="Optional path to Pro/Team custom_rules.json")
    p_audit.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none", help="Exit with code 1 if any finding meets or exceeds this severity")

    p_budget = sub.add_parser("budget-check", help="Forecast monthly LLM API spend and calculate hybrid routing savings")
    p_budget.add_argument("--model", default="claude-sonnet-4", help=f"Model ID ({', '.join(sorted(MODEL_PRICING_PER_1M))})")
    p_budget.add_argument("--input-tokens", type=int, default=6000)
    p_budget.add_argument("--output-tokens", type=int, default=1200)
    p_budget.add_argument("--calls-per-day", type=int, default=100)
    p_budget.add_argument("--monthly-cap", type=float, default=200.0)
    p_budget.add_argument("--json", action="store_true")
    p_budget.add_argument("--strict", action="store_true", help="Exit with code 1 when projected spend exceeds monthly cap")

    p_init = sub.add_parser("init-guardrail", help="Generate a .agentguard.json policy file in target repo")
    p_init.add_argument("path", nargs="?", default=".")
    p_init.add_argument("--monthly-cap", type=float, default=200.0)
    p_init.add_argument("--dry-run", action="store_true", help="Print policy JSON without writing file")

    p_pack = sub.add_parser("pack", help="Pack repo files into a token-budgeted, secret-safe LLM context bundle")
    p_pack.add_argument("path", nargs="?", default=".", help="Repository path to pack")
    p_pack.add_argument("--max-tokens", type=int, default=32000, help="Maximum estimated tokens (default: 32000)")
    p_pack.add_argument("--out", default="", help="Optional Markdown file path to write context pack")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        target = Path(args.path)
        if not target.exists():
            print(f"[AgentGuard] Error: path not found: {target}", file=sys.stderr)
            return 2
        rules_path = Path(args.rules) if args.rules else None
        report = audit_repository(target, monthly_budget_usd=args.budget, rules_path=rules_path)
        if args.format == "json":
            rendered = json.dumps(report, indent=2, ensure_ascii=False)
        elif args.format == "markdown":
            rendered = render_markdown(report)
        elif args.format == "html":
            rendered = render_html(report)
        else:
            rendered = render_terminal(report)

        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            print(f"[AgentGuard] Report written to {out_path} (Score: {report['score']}/100, Grade: {report['grade']})")
        else:
            print(rendered)

        if args.fail_on != "none":
            threshold = SEVERITY_ORDER[args.fail_on]
            if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in report["findings"]):
                return 1
        return 0

    if args.command == "budget-check":
        return run_budget_check(args)

    if args.command == "init-guardrail":
        return run_init_guardrail(args)

    if args.command == "pack":
        return run_pack(args)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
