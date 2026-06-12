"""
report.py - Output rendering for crack results and audit analysis.
Supports terminal (ANSI colour), Markdown, JSON, and plain text.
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
    out.append(_col(RED + BOLD,
        "╔══════════════════════════════════════════════════════════╗\n"
        "║          Password Auditor & Hash Cracker                 ║\n"
        "╚══════════════════════════════════════════════════════════╝"))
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
    out.append(f"  Not cracked      : {session_result['uncracked']}")
    out.append(f"  Crack rate       : {_col(rate_col, f'{rate:.1f}%')}")
    out.append(f"  Total attempts   : {attempts:,}")
    out.append(f"  Speed            : {speed:,} attempts/s")
    out.append(f"  Elapsed          : {elapsed:.1f}s")
    out.append("")

    for mode, count, secs in session_result.get("mode_log", []):
        out.append(f"  {mode:<16}: {count} cracked in {secs:.1f}s")
    out.append("")

    # ── Cracked passwords
    if cracked:
        out.append(_col(BOLD, "── Cracked Passwords ─────────────────────────────────────"))

        strength_map = {}
        for a in audit.get("analysis", []):
            strength_map[id(a["record"])] = a["score"]

        for record in session_result["records"]:
            if record.is_cracked():
                user  = f"[{record.username}] " if record.username else ""
                src   = f"({record.source_file})" if record.source_file else ""
                score = strength_map.get(id(record), {})
                s     = score.get("strength", "?")
                ent   = score.get("adjusted_entropy", 0)
                pats  = score.get("patterns", [])
                strength_info = (
                    f" [{_col(_strength_colour(s), s)} | {ent:.0f} bits"
                    + (f" | {','.join(pats[:2])}" if pats else "")
                    + "]"
                )
                out.append(
                    f"  {_col(GREEN, '✓')} {user}{record.hash_str[:20]}... → "
                    f"{_col(BOLD, record.plaintext)}{strength_info} {_col(DIM, src)}"
                )
        out.append("")

    # ── Uncracked
    uncracked_records = [r for r in session_result["records"] if not r.is_cracked()]
    if uncracked_records:
        out.append(_col(BOLD, f"── Uncracked ({len(uncracked_records)}) ──────────────────────────────────"))
        out.append(
            _col(DIM, "  Strength unknown — may be strong, or simply not in wordlist")
        )
        for record in uncracked_records[:10]:  # cap display at 10
            user = f"[{record.username}] " if record.username else ""
            out.append(f"  {_col(YELLOW, '?')} {user}{record.hash_str[:32]}... ({record.fmt})")
        if len(uncracked_records) > 10:
            out.append(f"  ... and {len(uncracked_records) - 10} more")
        out.append("")

    # ── Strength distribution
    dist = audit.get("distribution", {})
    if dist:
        out.append(_col(BOLD, "── Password Strength Distribution ────────────────────────"))
        order = ["Very Weak", "Weak", "Moderate", "Strong", "Very Strong"]
        for level in order:
            count = dist.get(level, 0)
            if count:
                bar = "█" * count + "░" * max(0, 20 - count)
                out.append(
                    f"  {_col(_strength_colour(level), f'{level:<12}')} {bar} {count}"
                )
        out.append(
            f"  Avg entropy : {audit['avg_entropy']} bits "
            f"{_col(DIM, '(adjusted for patterns)')}"
        )
        out.append("")

    # ── Policy violations
    violations = audit.get("policy_violations", [])
    if violations:
        out.append(_col(BOLD, f"── Policy Violations ({len(violations)}) "
                        "──────────────────────────"))
        for v in violations:
            viols = ", ".join(v["violations"])
            out.append(
                f"  {_col(RED, '✗')} {v['username']}: "
                f"{_col(BOLD, v['password'])} — {viols}"
            )
        out.append("")

    # ── Pattern summary
    patterns = audit.get("pattern_summary", {})
    if patterns:
        out.append(_col(BOLD, "── Password Patterns ─────────────────────────────────────"))
        for pattern, count in sorted(patterns.items(), key=lambda x: -x[1]):
            out.append(f"  {pattern:<28} {count} occurrence(s)")
        out.append("")

    # ── Reused passwords
    top = audit.get("top_passwords", [])
    if top:
        out.append(_col(BOLD, "── Reused Passwords ──────────────────────────────────────"))
        for entry in top:
            out.append(
                f"  {_col(YELLOW, entry['password']):<30} "
                f"used by {entry['count']} accounts"
            )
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
    uncracked_count = session_result["uncracked"]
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
    out.append(f"| **Not cracked** | {uncracked_count} (strength unknown) |")
    out.append(f"| **Total attempts** | {attempts:,} |")
    out.append(f"| **Speed** | {speed:,}/s |")
    out.append(f"| **Elapsed** | {elapsed:.1f}s |")
    out.append(f"| **Avg password entropy** | {audit.get('avg_entropy', 'N/A')} bits (adjusted) |")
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

    # Cracked passwords
    out.append("## Cracked Passwords")
    out.append("")

    strength_map = {}
    for a in audit.get("analysis", []):
        strength_map[id(a["record"])] = a["score"]

    out.append("| Username | Hash (partial) | Plaintext | Format | Method | Strength | Entropy |")
    out.append("|----------|---------------|-----------|--------|--------|----------|---------|")

    for record in session_result["records"]:
        if record.is_cracked():
            user     = record.username or "—"
            h        = f"`{record.hash_str[:20]}...`"
            pw       = f"`{record.plaintext}`"
            fmt      = record.fmt
            method   = record.cracked_by or "—"
            score    = strength_map.get(id(record), {})
            strength = _md_strength_badge(score.get("strength", "Unknown"))
            ent      = f"{score.get('adjusted_entropy', '?'):.0f} bits" if score else "—"
            patterns = score.get("patterns", [])
            # Flag if common_word pattern fired — this is the XKCD fix surfaced
            if "common_word" in patterns:
                strength += " ⚠️"
            out.append(f"| {user} | {h} | {pw} | {fmt} | {method} | {strength} | {ent} |")
    out.append("")
    out.append(
        "> ⚠️ Strength marked with ⚠️ contains a known dictionary word — "
        "entropy is penalised accordingly regardless of length."
    )
    out.append("")

    # Uncracked hashes
    uncracked = [r for r in session_result["records"] if not r.is_cracked()]
    if uncracked:
        out.append("## Uncracked Hashes")
        out.append("")
        out.append(
            "> **Strength unknown.** These hashes were not cracked by the configured "
            "wordlist and modes. They may be strong passwords, or simply absent from "
            "the wordlist used. Do not assume they are secure without further analysis."
        )
        out.append("")
        out.append("| Username | Hash (partial) | Format |")
        out.append("|----------|---------------|--------|")
        for r in uncracked:
            user = r.username or "—"
            out.append(f"| {user} | `{r.hash_str[:32]}...` | {r.fmt} |")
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
                out.append(
                    f"| {_md_strength_badge(level)} | {count} | {pct:.1f}% |"
                )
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
        out.append("| Pattern | Occurrences | Notes |")
        out.append("|---------|-------------|-------|")
        pattern_notes = {
            "common_word":         "Contains known dictionary word — entropy penalised",
            "keyboard_walk":       "Keyboard sequence (qwerty, asdf) — trivially guessable",
            "sequential_digits":   "Sequential numbers — common suffix pattern",
            "year_suffix":         "Year appended — very common mutation",
            "repeated_chars":      "Repeated characters — reduces effective entropy",
            "passphrase_structure":"Multiple words — passphrase structure detected",
            "letters_only":        "No digits or special chars",
            "digits_only":         "No letters",
            "special_suffix_only": "Special chars only as suffix — common pattern",
        }
        for pattern, count in sorted(patterns.items(), key=lambda x: -x[1]):
            note = pattern_notes.get(pattern, "")
            out.append(f"| `{pattern}` | {count} | {note} |")
        out.append("")

    # Reused passwords
    top = audit.get("top_passwords", [])
    if top:
        out.append("## Reused Passwords")
        out.append("")
        out.append("| Password | Accounts Using It |")
        out.append("|----------|-------------------|")
        for entry in top:
            out.append(f"| `{entry['password']}` | {entry['count']} |")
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
    strength_map = {}
    for a in audit.get("analysis", []):
        strength_map[id(a["record"])] = a["score"]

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
            "mode_log": [
                {"mode": m, "cracked": c, "elapsed_s": round(e, 2)}
                for m, c, e in session_result.get("mode_log", [])
            ],
        },
        "cracked": [
            {
                **r.to_dict(),
                "strength":         strength_map.get(id(r), {}).get("strength"),
                "adjusted_entropy": strength_map.get(id(r), {}).get("adjusted_entropy"),
                "patterns":         strength_map.get(id(r), {}).get("patterns", []),
            }
            for r in session_result["records"] if r.is_cracked()
        ],
        "uncracked": [
            {**r.to_dict(), "strength": "unknown"}
            for r in session_result["records"] if not r.is_cracked()
        ],
        "audit": {
            "distribution":        audit.get("distribution", {}),
            "policy_violations":   [
                {k: v for k, v in pv.items() if k != "record"}
                for pv in audit.get("policy_violations", [])
            ],
            "top_passwords":       audit.get("top_passwords", []),
            "pattern_summary":     audit.get("pattern_summary", {}),
            "method_breakdown":    audit.get("method_breakdown", {}),
            "length_distribution": audit.get("length_distribution", {}),
            "avg_entropy_bits":    audit.get("avg_entropy", 0),
            "uncracked_note":      audit.get("uncracked_note"),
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
