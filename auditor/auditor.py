"""
auditor.py - Password strength analysis and policy violation reporting
Analyses cracked plaintexts and produces distribution + policy report.
"""

import re
import math
import string
from collections import Counter


# ─────────────────────────────────────────────
# Strength scoring
# ─────────────────────────────────────────────

def _entropy_bits(password: str) -> float:
    """Estimate password entropy in bits based on character set used."""
    charset_size = 0
    if re.search(r"[a-z]", password):
        charset_size += 26
    if re.search(r"[A-Z]", password):
        charset_size += 26
    if re.search(r"[0-9]", password):
        charset_size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        charset_size += 32  # approximate special chars
    if charset_size == 0:
        charset_size = 1
    return len(password) * math.log2(charset_size)


def _check_common_patterns(password: str) -> list:
    """Return list of pattern names found in password."""
    patterns = []
    p = password.lower()

    if re.match(r"^[a-z]+$", p):
        patterns.append("letters_only")
    if re.match(r"^\d+$", password):
        patterns.append("digits_only")
    if re.search(r"(012|123|234|345|456|567|678|789|890)", password):
        patterns.append("sequential_digits")
    if re.search(r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)", p):
        patterns.append("sequential_letters")
    if re.search(r"(.)\1{2,}", password):
        patterns.append("repeated_chars")
    if re.search(r"(qwerty|asdf|zxcv|qazwsx)", p):
        patterns.append("keyboard_walk")
    if re.search(r"(19|20)\d{2}$", password):
        patterns.append("year_suffix")
    if re.search(r"(password|passwd|pass|secret|admin|login|welcome|letmein|monkey|dragon|master|shadow)", p):
        patterns.append("common_word")
    if re.search(r"[!@#$]+$", password):
        patterns.append("special_suffix_only")

    return patterns


STRENGTH_LEVELS = [
    (0,  20,  "Very Weak",  "critical"),
    (20, 35,  "Weak",       "warning"),
    (35, 50,  "Moderate",   "info"),
    (50, 65,  "Strong",     "clean"),
    (65, 999, "Very Strong","clean"),
]


def score_password(password: str) -> dict:
    """
    Score a single password. Returns dict with strength label, entropy, patterns.
    """
    entropy  = _entropy_bits(password)
    patterns = _check_common_patterns(password)

    # Penalise for bad patterns
    penalty = len(patterns) * 5
    adjusted_entropy = max(0, entropy - penalty)

    strength_label  = "Unknown"
    strength_colour = "info"
    for lo, hi, label, colour in STRENGTH_LEVELS:
        if lo <= adjusted_entropy < hi:
            strength_label  = label
            strength_colour = colour
            break

    return {
        "password":         password,
        "length":           len(password),
        "entropy_bits":     round(entropy, 1),
        "adjusted_entropy": round(adjusted_entropy, 1),
        "strength":         strength_label,
        "strength_colour":  strength_colour,
        "patterns":         patterns,
        "has_upper":        bool(re.search(r"[A-Z]", password)),
        "has_lower":        bool(re.search(r"[a-z]", password)),
        "has_digit":        bool(re.search(r"\d", password)),
        "has_special":      bool(re.search(r"[^a-zA-Z0-9]", password)),
    }


# ─────────────────────────────────────────────
# Policy checker
# ─────────────────────────────────────────────

DEFAULT_POLICY = {
    "min_length":      8,
    "require_upper":   True,
    "require_lower":   True,
    "require_digit":   True,
    "require_special": False,
    "max_entropy_weak": 35,  # below this = policy violation regardless
}


def check_policy(password: str, policy: dict = None) -> list:
    """
    Check a password against a policy.
    Returns list of violation strings (empty = compliant).
    """
    p = policy or DEFAULT_POLICY
    violations = []

    if len(password) < p.get("min_length", 8):
        violations.append(f"Too short (min {p['min_length']} chars, got {len(password)})")
    if p.get("require_upper") and not re.search(r"[A-Z]", password):
        violations.append("No uppercase letter")
    if p.get("require_lower") and not re.search(r"[a-z]", password):
        violations.append("No lowercase letter")
    if p.get("require_digit") and not re.search(r"\d", password):
        violations.append("No digit")
    if p.get("require_special") and not re.search(r"[^a-zA-Z0-9]", password):
        violations.append("No special character")

    score = score_password(password)
    if score["adjusted_entropy"] < p.get("max_entropy_weak", 35):
        violations.append(
            f"Entropy too low ({score['adjusted_entropy']:.0f} bits — "
            f"strength: {score['strength']})"
        )

    return violations


# ─────────────────────────────────────────────
# Batch analysis
# ─────────────────────────────────────────────

def analyse_cracked(records: list, policy: dict = None) -> dict:
    """
    Analyse all cracked password records.
    Returns full audit report dict.
    """
    cracked = [r for r in records if r.is_cracked()]

    if not cracked:
        return {
            "total_cracked": 0,
            "analysis":      [],
            "distribution":  {},
            "policy_violations": [],
            "top_passwords": [],
            "pattern_summary": {},
        }

    # Per-password analysis
    analysis = []
    for record in cracked:
        pw     = record.plaintext
        scored = score_password(pw)
        violations = check_policy(pw, policy)
        analysis.append({
            "record":     record,
            "score":      scored,
            "violations": violations,
        })

    # Strength distribution
    dist = Counter(a["score"]["strength"] for a in analysis)

    # Policy violations
    violations_list = [
        {
            "username": a["record"].username or "unknown",
            "hash":     a["record"].hash_str[:16] + "...",
            "password": a["record"].plaintext,
            "violations": a["violations"],
            "strength": a["score"]["strength"],
        }
        for a in analysis if a["violations"]
    ]

    # Top repeated passwords
    pw_counts = Counter(a["record"].plaintext for a in analysis)
    top_passwords = [
        {"password": pw, "count": count}
        for pw, count in pw_counts.most_common(10)
        if count > 1
    ]

    # Pattern summary
    all_patterns = []
    for a in analysis:
        all_patterns.extend(a["score"]["patterns"])
    pattern_summary = dict(Counter(all_patterns).most_common())

    # Cracked-by method breakdown
    method_breakdown = Counter(r.cracked_by for r in cracked)

    # Length distribution
    length_dist = Counter(len(r.plaintext) for r in cracked)

    # Average entropy of cracked passwords
    avg_entropy = (
        sum(a["score"]["entropy_bits"] for a in analysis) / len(analysis)
        if analysis else 0
    )

    return {
        "total_cracked":      len(cracked),
        "analysis":           analysis,
        "distribution":       dict(dist),
        "policy_violations":  violations_list,
        "top_passwords":      top_passwords,
        "pattern_summary":    pattern_summary,
        "method_breakdown":   dict(method_breakdown),
        "length_distribution": dict(sorted(length_dist.items())),
        "avg_entropy":        round(avg_entropy, 1),
        "weakest":            min(analysis, key=lambda a: a["score"]["adjusted_entropy"]),
        "strongest":          max(analysis, key=lambda a: a["score"]["adjusted_entropy"]),
    }
