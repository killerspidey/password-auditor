"""
mutations.py - Rule-based password mutation engine
Generates candidate passwords from a base word using common real-world rules.
"""

import itertools
import re


# ─────────────────────────────────────────────
# Common substitution tables
# ─────────────────────────────────────────────

LEET_MAP = {
    "a": ["@", "4"],
    "e": ["3"],
    "i": ["1", "!"],
    "o": ["0"],
    "s": ["$", "5"],
    "t": ["7"],
    "l": ["1"],
    "g": ["9"],
    "b": ["8"],
    "z": ["2"],
}

COMMON_SUFFIXES = [
    "1", "12", "123", "1234", "12345", "123456",
    "!", "!!", "!1", "1!", "!!!", "#",
    "2023", "2024", "2025",
    "01", "007",
    "@1", "@123",
]

COMMON_PREFIXES = [
    "1", "!", "The", "the",
]

KEYBOARD_WALKS = [
    "qwerty", "qwert", "asdf", "zxcv", "1q2w3e",
]


# ─────────────────────────────────────────────
# Individual mutation functions
# ─────────────────────────────────────────────

def _capitalise_first(word: str) -> list:
    return [word.capitalize()]


def _all_caps(word: str) -> list:
    return [word.upper()]


def _all_lower(word: str) -> list:
    return [word.lower()]


def _toggle_case(word: str) -> list:
    """Alternate case: hElLo"""
    return ["".join(c.upper() if i % 2 == 0 else c.lower()
                    for i, c in enumerate(word))]


def _reverse(word: str) -> list:
    return [word[::-1]]


def _duplicate(word: str) -> list:
    return [word + word, word + word.lower(), word + word.upper()]


def _append_suffixes(word: str) -> list:
    return [word + s for s in COMMON_SUFFIXES]


def _prepend_prefixes(word: str) -> list:
    return [p + word for p in COMMON_PREFIXES]


def _leet_substitutions(word: str, max_combos: int = 8) -> list:
    """
    Apply leet substitutions. Generates combinations up to max_combos
    to avoid exponential blowup on long words.
    """
    results = []
    chars   = list(word.lower())
    # Find positions that can be substituted
    positions = [(i, LEET_MAP[c]) for i, c in enumerate(chars) if c in LEET_MAP]

    if not positions:
        return results

    # Generate combinations — cap to avoid blowup
    for r in range(1, min(len(positions) + 1, 4)):
        for combo in itertools.combinations(positions, r):
            variant = list(chars)
            for pos, replacements in combo:
                variant[pos] = replacements[0]  # use first leet replacement
            candidate = "".join(variant)
            if candidate not in results and candidate != word:
                results.append(candidate)
            if len(results) >= max_combos:
                return results

    return results[:max_combos]


def _year_append(word: str) -> list:
    years = [str(y) for y in range(1970, 2026)]
    return [word + y for y in years] + [word.capitalize() + y for y in years[-10:]]


def _number_append(word: str) -> list:
    """Append 1-4 digit numbers — limit range to keep it practical."""
    results = []
    for n in list(range(0, 100)) + list(range(100, 1000, 10)):
        results.append(word + str(n))
        results.append(word.capitalize() + str(n))
    return results


def _special_wrap(word: str) -> list:
    """Wrap word in common special chars."""
    return [
        "!" + word + "!",
        "@" + word,
        word + "@",
        word + "!",
        word + "!!",
        word + "#1",
    ]


def _double_capitalise(word: str) -> list:
    """Title case variants."""
    return [word.title()]


# ─────────────────────────────────────────────
# Rule sets
# ─────────────────────────────────────────────

# Rules are (name, function, enabled_by_default)
ALL_RULES = [
    ("capitalise",      _capitalise_first,   True),
    ("uppercase",       _all_caps,           True),
    ("lowercase",       _all_lower,          True),
    ("toggle_case",     _toggle_case,        True),
    ("reverse",         _reverse,            True),
    ("duplicate",       _duplicate,          True),
    ("suffix",          _append_suffixes,    True),
    ("prefix",          _prepend_prefixes,   True),
    ("leet",            _leet_substitutions, True),
    ("year",            _year_append,        True),
    ("numbers",         _number_append,      False),  # off by default — too large
    ("special_wrap",    _special_wrap,       True),
    ("title_case",      _double_capitalise,  True),
]

DEFAULT_RULES = [name for name, _, default in ALL_RULES if default]


# ─────────────────────────────────────────────
# Generator
# ─────────────────────────────────────────────

class MutationEngine:
    """
    Applies rule-based mutations to a wordlist, yielding candidate passwords.
    Designed as a generator to avoid loading all mutations into memory.
    """

    def __init__(self, rules: list = None):
        self.rules = rules or DEFAULT_RULES
        self._rule_fns = {name: fn for name, fn, _ in ALL_RULES}

    def mutate(self, word: str) -> list:
        """Apply all enabled rules to a single word, return unique candidates."""
        candidates = set()
        candidates.add(word)  # always include original

        for rule_name in self.rules:
            fn = self._rule_fns.get(rule_name)
            if fn:
                try:
                    for candidate in fn(word):
                        if candidate and len(candidate) >= 1:
                            candidates.add(candidate)
                except Exception:
                    pass

        return list(candidates)

    def generate(self, wordlist_iter) -> "generator":
        """
        Generator that yields (word, is_mutation, base_word) tuples.
        wordlist_iter: iterable of base words (e.g. open file handle).
        """
        seen = set()
        for base_word in wordlist_iter:
            base_word = base_word.strip()
            if not base_word or base_word.startswith("#"):
                continue

            # Yield the original word first
            if base_word not in seen:
                seen.add(base_word)
                yield (base_word, False, base_word)

            # Yield mutations
            for candidate in self.mutate(base_word):
                if candidate not in seen:
                    seen.add(candidate)
                    yield (candidate, True, base_word)

    def list_rules(self) -> list:
        return self.rules

    @staticmethod
    def available_rules() -> list:
        return [(name, fn.__doc__ or "") for name, fn, _ in ALL_RULES]
