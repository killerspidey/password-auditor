"""
auditor.py - Password strength analysis and policy violation reporting.
Fixes entropy scoring for dictionary-structure passwords (XKCD problem).
"""

import re
import math
from collections import Counter


# ─────────────────────────────────────────────
# Strength scoring
# ─────────────────────────────────────────────

# Words that should be heavily penalised even if long
KNOWN_WEAK_WORDS = {
    "password", "passwd", "pass", "secret", "admin", "login",
    "welcome", "letmein", "monkey", "dragon", "master", "shadow",
    "superman", "batman", "sunshine", "princess", "football",
    "baseball", "iloveyou", "starwars", "michael", "hunter",
    "qwerty", "abc123", "correct", "horse", "battery", "staple",
    "trustno", "whatever", "hello", "access", "696969",
}


def _entropy_bits(password: str) -> float:
    """Estimate password entropy in bits based on character set used."""
    charset_size = 0
    if re.search(r"[a-z]", password):  charset_size += 26
    if re.search(r"[A-Z]", password):  charset_size += 26
    if re.search(r"[0-9]", password):  charset_size += 10
    if re.search(r"[^a-zA-Z0-9]", password): charset_size += 32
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
    if re.search(r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm"
                 r"|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)", p):
        patterns.append("sequential_letters")
    if re.search(r"(.)\1{2,}", password):
        patterns.append("repeated_chars")
    if re.search(r"(qwerty|asdf|zxcv|qazwsx)", p):
        patterns.append("keyboard_walk")
    if re.search(r"(19|20)\d{2}$", password):
        patterns.append("year_suffix")
    if re.search(r"(19|20)\d{2}", password):
        patterns.append("year_embedded")

    # Dictionary-structure detection — penalise known weak words
    # even when combined with numbers/special chars (XKCD problem)
    words_found = []
    for weak in KNOWN_WEAK_WORDS:
        if weak in p:
            words_found.append(weak)
    if words_found:
        patterns.append("common_word")

    # Detect concatenated dictionary words e.g. correct-horse-battery
    # Heuristic: 3+ alpha segments separated by non-alpha
    segments = re.findall(r"[a-zA-Z]{4,}", password)
    if len(segments) >= 3:
        patterns.append("passphrase_structure")

    if re.search(r"[!@#$]+$", password):
        patterns.append("special_suffix_only")

    return patterns


def _adjusted_entropy(password: str, patterns: list) -> float:
    """
    Compute entropy then apply pattern penalties.

    Key fix vs original: common_word now carries a heavy penalty (25 bits)
    because the theoretical charset entropy of "correct-horse-battery-staple"
    looks high (Very Strong) but it's a famous example in every wordlist.
    passphrase_structure gets a moderate penalty — passphrases are stronger
    than single dictionary words but weaker than pure random.
    """
    raw = _entropy_bits(password)

    penalties = {
        "letters_only":        5,
        "digits_only":         8,
        "sequential_digits":   10,
        "sequential_letters":  10,
        "repeated_chars":      10,
        "keyboard_walk":       15,
        "year_suffix":         5,
        "year_embedded":       3,
        "common_word":         25,  # heavy — this fixes the XKCD overestimate
        "passphrase_structure": 8,
        "special_suffix_only": 5,
    }

    total_penalty = sum(penalties.get(p, 0) for p in patterns)
    return max(0.0, raw - total_penalty)


STRENGTH_LEVELS = [
    (0,  20,  "Very Weak",   "critical"),
    (20, 35,  "Weak",        "warning"),
    (35, 50,  "Moderate",    "info"),
    (50, 65,  "Strong",      "clean"),
    (65, 999, "Very Strong", "clean"),
]


def score_password(password: str) -> dict:
    """Score a single password. Returns dict with strength, entropy, patterns."""
    patterns  = _check_common_patterns(password)
    raw_ent   = round(_entropy_bits(password), 1)
    adj_ent   = round(_adjusted_entropy(password, patterns), 1)

    strength_label  = "Unknown"
    strength_colour = "info"
    for lo, hi, label, colour in STRENGTH_LEVELS:
        if lo <= adj_ent < hi:
            strength_label  = label
            strength_colour = colour
            break

    return {
        "password":         password,
        "length":           len(password),
        "entropy_bits":     raw_ent,
        "adjusted_entropy": adj_ent,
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
    "min_length":       8,
    "require_upper":    True,
    "require_lower":    True,
    "require_digit":    True,
    "require_special":  False,
    "max_entropy_weak": 35,
}


def check_policy(password: str, policy: dict = None) -> list:
    """Check password against policy. Returns list of violations."""
    p          = policy or DEFAULT_POLICY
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

    scored = score_password(password)
    if scored["adjusted_entropy"] < p.get("max_entropy_weak", 35):
        violations.append(
            f"Entropy too low ({scored['adjusted_entropy']:.0f} bits — "
            f"strength: {scored['strength']})"
        )

    return violations


# ─────────────────────────────────────────────
# Batch analysis
# ─────────────────────────────────────────────

def analyse_cracked(records: list, policy: dict = None) -> dict:
    """Analyse all cracked password records. Returns full audit dict."""
    cracked   = [r for r in records if r.is_cracked()]
    uncracked = [r for r in records if not r.is_cracked()]

    if not cracked:
        return {
            "total_cracked":     0,
            "total_uncracked":   len(uncracked),
            "analysis":          [],
            "distribution":      {},
            "policy_violations": [],
            "top_passwords":     [],
            "pattern_summary":   {},
            "method_breakdown":  {},
            "uncracked_note":    (
                f"{len(uncracked)} hashes not cracked — "
                "strength unknown, may be strong or simply not in wordlist"
            ) if uncracked else None,
        }

    # Per-password analysis
    analysis = []
    for record in cracked:
        pw         = record.plaintext
        scored     = score_password(pw)
        violations = check_policy(pw, policy)
        analysis.append({
            "record":     record,
            "score":      scored,
            "violations": violations,
        })

    dist            = Counter(a["score"]["strength"] for a in analysis)
    violations_list = [
        {
            "username":   a["record"].username or "unknown",
            "hash":       a["record"].hash_str[:16] + "...",
            "password":   a["record"].plaintext,
            "violations": a["violations"],
            "strength":   a["score"]["strength"],
        }
        for a in analysis if a["violations"]
    ]

    pw_counts     = Counter(a["record"].plaintext for a in analysis)
    top_passwords = [
        {"password": pw, "count": count}
        for pw, count in pw_counts.most_common(10)
        if count > 1
    ]

    all_patterns    = []
    for a in analysis:
        all_patterns.extend(a["score"]["patterns"])
    pattern_summary = dict(Counter(all_patterns).most_common())
    method_breakdown = Counter(r.cracked_by for r in cracked)
    length_dist     = Counter(len(r.plaintext) for r in cracked)
    avg_entropy     = (
        sum(a["score"]["entropy_bits"] for a in analysis) / len(analysis)
        if analysis else 0
    )

    return {
        "total_cracked":       len(cracked),
        "total_uncracked":     len(uncracked),
        "analysis":            analysis,
        "distribution":        dict(dist),
        "policy_violations":   violations_list,
        "top_passwords":       top_passwords,
        "pattern_summary":     pattern_summary,
        "method_breakdown":    dict(method_breakdown),
        "length_distribution": dict(sorted(length_dist.items())),
        "avg_entropy":         round(avg_entropy, 1),
        "weakest":             min(analysis, key=lambda a: a["score"]["adjusted_entropy"]),
        "strongest":           max(analysis, key=lambda a: a["score"]["adjusted_entropy"]),
        "uncracked_note": (
            f"{len(uncracked)} hashes not cracked — "
            "strength unknown, may be strong or simply not in wordlist"
        ) if uncracked else None,
    }
