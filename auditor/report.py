"""
report.py - Output rendering for crack results and audit analysis
Supports terminal (ANSI colour), Markdown, and JSON.
"""

import json
import os
import sys
from datetime import datetime


# ─────────────────────────────────────────────
# ANSI
# ─────────────────────────────────────────────

RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"


def _use_colour() -> bool:
    return sys.stdout.isatty()


def _col(colour: str, text: str) -> str:
    if not _use_colour():
        return text
    return colour + text + RESET


def _strength_colour(strength: str) -> str:
    return {
        "Very Weak":   RED + BOLD,
        "Weak":        RED,
        "Moderate":    YELLOW,
        "Strong":      GREEN,
        "Very Strong": GREEN + BOLD,
    }.get(strength, "")


def _md_strength_badge(strength: str) -> str:
    return {
        "Very Weak":   "🔴 Very Weak",
        "Weak":        "🟠 Weak",
        "Moderate":    "🟡 Moderate",
        "Strong":      "🟢 Strong",
        "Very Strong": "💚 Very Strong",
    }.get(strength, strength)


# ─────────────────────────────────────────────
# Terminal renderer
# ─────────────────────────────────────────────

def render_terminal(session_result: dict, audit: dict) -> str:
    out = []
    sep = "─" * 62

    out.append("")
    out.append(_col(RED + BOLD, "╔══════════════════════════════════════════════════════════╗"))
    out.append(_col(RED + BOLD, "║          Password Auditor & Hash Cracker                 ║"))
    out.append(_col(RED + BOLD, "╚══════════════════════════════════════════════════════════╝"))
    out.append(f"  Date    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    out.append("")

    # ── Crack summary
    total    = session_result["total"]
    cracked  = session_result["cracked"]
    rate     = session_result["crack_rate"]
    elapsed  = session_result["elapsed_s"]
    attempts = session_result["total_attempts"]
    speed    = session_result["attempts_per_s"]

    rate_col = RED + BOLD if rate > 60 else (YELLOW if rate > 30 else GREEN)
    out.append(_col(BOLD, "── Crack Results ─────────────────────────────────────────"))
    out.append(f"  Hashes submitted : {total}")
    out.append(f"  Cracked          : {cracked}")
    out.append(f"  Crack rate       : {_col(rate_col, f'{rate:.1f}%')}")
    out.append(f"  Total attempts   : {attempts:,}")
    out.append(f"  Speed            : {speed:,} attempts/s")
    out.append(f"  Elapsed          : {elapsed:.1f}s")
    out.append("")

    # Mode breakdown
    for mode, count, secs in session_result.get("mode_log", []):
        out.append(f"  {mode:<16}: {count} cracked in {secs:.1f}s")
    out.append("")

    # ── Cracked passwords
    out.append(_col(BOLD, "── Cracked Passwords ─────────────────────────────────────"))
    for record in session_result["records"]:
        if record.is_cracked():
            user = f"[{record.username}] " if record.username else ""
            src  = f"({record.source_file})" if record.source_file else ""
            strength_info = ""
            # Find strength in audit
            for a in audit.get("analysis", []):
                if a["record"] is record:
                    s = a["score"]["strength"]
                    strength_info = f" [{_col(_strength_colour(s), s)}]"
                    break
            out.append(f"  {_col(GREEN, '✓')} {user}{record.hash_str[:20]}... → "
                       f"{_col(BOLD, record.plaintext)}{strength_info} {_col(DIM, src)}")
    out.append("")

    # ── Strength distribution
    if audit.get("distribution"):
        out.append(_col(BOLD, "── Password Strength Distribution ────────────────────────"))
        order = ["Very Weak", "Weak", "Moderate", "Strong", "Very Strong"]
        for level in order:
            count = audit["distribution"].get(level, 0)
            if count:
                bar   = "█" * count + "░" * max(0, 20 - count)
                col   = _strength_colour(level)
                out.append(f"  {_col(col, f'{level:<12}')} {bar} {count}")
        out.append(f"  Avg entropy : {audit['avg_entropy']} bits")
        out.append("")

    # ── Policy violations
    violations = audit.get("policy_violations", [])
    if violations:
        out.append(_col(BOLD, f"── Policy Violations ({len(violations)}) ──────────────────────────"))
        for v in violations:
            user = v["username"]
            pw   = v["password"]
            viols = ", ".join(v["violations"])
            out.append(f"  {_col(RED, '✗')} {user}: {_col(BOLD, pw)} — {viols}")
        out.append("")

    # ── Pattern summary
    patterns = audit.get("pattern_summary", {})
    if patterns:
        out.append(_col(BOLD, "── Password Patterns ─────────────────────────────────────"))
        for pattern, count in sorted(patterns.items(), key=lambda x: -x[1]):
            out.append(f"  {pattern:<25} {count} occurrence(s)")
        out.append("")

    # ── Top reused
    top = audit.get("top_passwords", [])
    if top:
        out.append(_col(BOLD, "── Reused Passwords ──────────────────────────────────────"))
        for entry in top:
            out.append(f"  {_col(YELLOW, entry['password']):<30} used by {entry['count']} accounts")
        out.append("")

    out.append(sep)
    out.append("  NOTE: Handle cracked credentials responsibly.")
    out.append("        Only use on systems you own or are authorised to test.")
    out.append("")

    return "\n".join(out)


# ─────────────────────────────────────────────
# Markdown renderer
# ─────────────────────────────────────────────

def render_markdown(session_result: dict, audit: dict) -> str:
    now      = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total    = session_result["total"]
    cracked  = session_result["cracked"]
    rate     = session_result["crack_rate"]
    elapsed  = session_result["elapsed_s"]
    attempts = session_result["total_attempts"]
    speed    = session_result["attempts_per_s"]

    out = []
    out.append("# Password Auditor — Crack Report")
    out.append("")
    out.append("| Field | Value |")
    out.append("|-------|-------|")
    out.append(f"| **Date** | {now} |")
    out.append(f"| **Hashes submitted** | {total} |")
    out.append(f"| **Cracked** | {cracked} ({rate:.1f}%) |")
    out.append(f"| **Total attempts** | {attempts:,} |")
    out.append(f"| **Speed** | {speed:,}/s |")
    out.append(f"| **Elapsed** | {elapsed:.1f}s |")
    out.append(f"| **Avg password entropy** | {audit.get('avg_entropy', 'N/A')} bits |")
    out.append("")

    # Mode breakdown
    if session_result.get("mode_log"):
        out.append("## Attack Mode Results")
        out.append("")
        out.append("| Mode | Cracked | Time |")
        out.append("|------|---------|------|")
        for mode, count, secs in session_result["mode_log"]:
            out.append(f"| {mode} | {count} | {secs:.1f}s |")
        out.append("")

    # Cracked passwords table
    out.append("## Cracked Passwords")
    out.append("")
    out.append("| Username | Hash (partial) | Plaintext | Format | Method | Strength |")
    out.append("|----------|---------------|-----------|--------|--------|----------|")

    strength_map = {}
    for a in audit.get("analysis", []):
        strength_map[id(a["record"])] = a["score"]["strength"]

    for record in session_result["records"]:
        if record.is_cracked():
            user     = record.username or "—"
            h        = f"`{record.hash_str[:20]}...`"
            pw       = f"`{record.plaintext}`"
            fmt      = record.fmt
            method   = record.cracked_by or "—"
            strength = _md_strength_badge(strength_map.get(id(record), "Unknown"))
            out.append(f"| {user} | {h} | {pw} | {fmt} | {method} | {strength} |")
    out.append("")

    # Strength distribution
    dist = audit.get("distribution", {})
    if dist:
        out.append("## Strength Distribution")
        out.append("")
        out.append("| Strength | Count | % of Cracked |")
        out.append("|----------|-------|--------------|")
        order = ["Very Weak", "Weak", "Moderate", "Strong", "Very Strong"]
        for level in order:
            count = dist.get(level, 0)
            if count:
                pct = count / cracked * 100 if cracked else 0
                out.append(f"| {_md_strength_badge(level)} | {count} | {pct:.1f}% |")
        out.append("")

    # Policy violations
    violations = audit.get("policy_violations", [])
    if violations:
        out.append(f"## Policy Violations ({len(violations)})")
        out.append("")
        out.append("| Username | Password | Strength | Violations |")
        out.append("|----------|----------|----------|------------|")
        for v in violations:
            viols = "; ".join(v["violations"])
            out.append(
                f"| {v['username']} | `{v['password']}` | "
                f"{_md_strength_badge(v['strength'])} | {viols} |"
            )
        out.append("")

    # Pattern analysis
    patterns = audit.get("pattern_summary", {})
    if patterns:
        out.append("## Password Patterns Detected")
        out.append("")
        out.append("| Pattern | Occurrences |")
        out.append("|---------|-------------|")
        for pattern, count in sorted(patterns.items(), key=lambda x: -x[1]):
            out.append(f"| `{pattern}` | {count} |")
        out.append("")

    # Reused passwords
    top = audit.get("top_passwords", [])
    if top:
        out.append("## Reused Passwords")
        out.append("")
        out.append("| Password | Accounts |")
        out.append("|----------|----------|")
        for entry in top:
            out.append(f"| `{entry['password']}` | {entry['count']} |")
        out.append("")

    # Uncracked hashes
    uncracked = [r for r in session_result["records"] if not r.is_cracked()]
    if uncracked:
        out.append("## Uncracked Hashes")
        out.append("")
        out.append("| Username | Hash (partial) | Format |")
        out.append("|----------|---------------|--------|")
        for r in uncracked:
            user = r.username or "—"
            out.append(f"| {user} | `{r.hash_str[:32]}...` | {r.fmt} |")
        out.append("")

    out.append("---")
    out.append("")
    out.append(
        "_Generated by [password-auditor](https://github.com/you/password-auditor). "
        "Handle all credential data responsibly. "
        "Only use on systems you own or have explicit written authorisation to test._"
    )
    out.append("")

    return "\n".join(out)


# ─────────────────────────────────────────────
# JSON renderer
# ─────────────────────────────────────────────

def render_json(session_result: dict, audit: dict) -> str:
    export = {
        "metadata": {
            "tool":      "password-auditor",
            "timestamp": datetime.now().isoformat(),
        },
        "summary": {
            "total":           session_result["total"],
            "cracked":         session_result["cracked"],
            "uncracked":       session_result["uncracked"],
            "crack_rate_pct":  round(session_result["crack_rate"], 2),
            "total_attempts":  session_result["total_attempts"],
            "elapsed_s":       round(session_result["elapsed_s"], 2),
            "attempts_per_s":  session_result["attempts_per_s"],
            "mode_log":        [
                {"mode": m, "cracked": c, "elapsed_s": round(e, 2)}
                for m, c, e in session_result.get("mode_log", [])
            ],
        },
        "cracked": [r.to_dict() for r in session_result["records"] if r.is_cracked()],
        "uncracked": [r.to_dict() for r in session_result["records"] if not r.is_cracked()],
        "audit": {
            "distribution":       audit.get("distribution", {}),
            "policy_violations":  [
                {k: v for k, v in pv.items() if k != "record"}
                for pv in audit.get("policy_violations", [])
            ],
            "top_passwords":      audit.get("top_passwords", []),
            "pattern_summary":    audit.get("pattern_summary", {}),
            "method_breakdown":   audit.get("method_breakdown", {}),
            "length_distribution":audit.get("length_distribution", {}),
            "avg_entropy_bits":   audit.get("avg_entropy", 0),
        }
    }
    return json.dumps(export, indent=2, default=str)


# ─────────────────────────────────────────────
# Plain text
# ─────────────────────────────────────────────

def render_txt(session_result: dict, audit: dict) -> str:
    orig = sys.stdout.isatty
    sys.stdout.isatty = lambda: False
    text = render_terminal(session_result, audit)
    sys.stdout.isatty = orig
    return text
