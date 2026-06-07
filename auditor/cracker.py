"""
cracker.py - Core cracking engine
Supports dictionary attack, rule-based mutation, and brute force.
Designed to crack multiple hashes in a single pass over the wordlist.
"""

import itertools
import string
import time
import os
import sys
from typing import Callable

from .hashes import HashRecord
from .mutations import MutationEngine


# ─────────────────────────────────────────────
# Progress tracker
# ─────────────────────────────────────────────

class Progress:
    """Lightweight progress reporter for terminal output."""

    def __init__(self, total_hashes: int, silent: bool = False):
        self.total_hashes  = total_hashes
        self.cracked       = 0
        self.attempts      = 0
        self.start_time    = time.time()
        self.silent        = silent
        self._last_print   = 0

    def tick(self, n: int = 1):
        self.attempts += n
        now = time.time()
        if not self.silent and now - self._last_print > 0.5:
            self._print()
            self._last_print = now

    def mark_cracked(self):
        self.cracked += 1
        if not self.silent:
            self._print()

    def _print(self):
        elapsed = time.time() - self.start_time
        rate    = int(self.attempts / elapsed) if elapsed > 0 else 0
        pct     = (self.cracked / self.total_hashes * 100) if self.total_hashes else 0
        line = (
            f"\r  [{self.cracked}/{self.total_hashes} cracked | "
            f"{self.attempts:,} attempts | "
            f"{rate:,}/s | "
            f"{pct:.1f}%]   "
        )
        sys.stdout.write(line)
        sys.stdout.flush()

    def done(self):
        if not self.silent:
            self._print()
            print()  # newline after progress line

    def elapsed(self) -> float:
        return time.time() - self.start_time


# ─────────────────────────────────────────────
# Dictionary attack
# ─────────────────────────────────────────────

def dictionary_attack(
    records: list[HashRecord],
    wordlist_path: str,
    progress: Progress,
    on_crack: Callable = None
) -> int:
    """
    Single-pass dictionary attack.
    Tries every word in wordlist against every uncracked hash.
    Returns number of hashes cracked in this pass.
    """
    cracked_count = 0
    uncracked     = [r for r in records if not r.is_cracked()]

    if not uncracked:
        return 0

    if not os.path.exists(wordlist_path):
        print(f"\n  [ERROR] Wordlist not found: {wordlist_path}")
        return 0

    try:
        with open(wordlist_path, "r", errors="ignore") as f:
            for line in f:
                word = line.rstrip("\n")
                if not word:
                    continue

                progress.tick()

                for record in uncracked[:]:
                    if record.is_cracked():
                        continue
                    if record.verify(word):
                        record.plaintext   = word
                        record.cracked_by  = "dictionary"
                        cracked_count     += 1
                        progress.mark_cracked()
                        uncracked.remove(record)
                        if on_crack:
                            on_crack(record)
                        if not uncracked:
                            return cracked_count

    except Exception as e:
        print(f"\n  [ERROR] Dictionary attack failed: {e}")

    return cracked_count


# ─────────────────────────────────────────────
# Mutation attack
# ─────────────────────────────────────────────

def mutation_attack(
    records: list[HashRecord],
    wordlist_path: str,
    progress: Progress,
    rules: list = None,
    on_crack: Callable = None
) -> int:
    """
    Rule-based mutation attack.
    Applies mutation rules to each wordlist word and tests variants.
    Returns number cracked.
    """
    cracked_count = 0
    uncracked     = [r for r in records if not r.is_cracked()]

    if not uncracked:
        return 0

    if not os.path.exists(wordlist_path):
        print(f"\n  [ERROR] Wordlist not found: {wordlist_path}")
        return 0

    engine = MutationEngine(rules=rules)

    try:
        with open(wordlist_path, "r", errors="ignore") as f:
            for line in f:
                base_word = line.strip()
                if not base_word:
                    continue

                candidates = engine.mutate(base_word)
                progress.tick(len(candidates))

                for candidate in candidates:
                    for record in uncracked[:]:
                        if record.is_cracked():
                            continue
                        if record.verify(candidate):
                            record.plaintext  = candidate
                            record.cracked_by = "mutation"
                            cracked_count    += 1
                            progress.mark_cracked()
                            uncracked.remove(record)
                            if on_crack:
                                on_crack(record)
                            if not uncracked:
                                return cracked_count

    except Exception as e:
        print(f"\n  [ERROR] Mutation attack failed: {e}")

    return cracked_count


# ─────────────────────────────────────────────
# Brute force attack
# ─────────────────────────────────────────────

CHARSETS = {
    "digits":     string.digits,
    "lowercase":  string.ascii_lowercase,
    "uppercase":  string.ascii_uppercase,
    "alpha":      string.ascii_letters,
    "alphanum":   string.ascii_letters + string.digits,
    "printable":  string.printable.strip(),
    "common":     string.ascii_lowercase + string.digits + "!@#$",
}


def brute_force_attack(
    records: list[HashRecord],
    charset: str = "alphanum",
    min_len: int = 1,
    max_len: int = 6,
    progress: Progress = None,
    on_crack: Callable = None
) -> int:
    """
    Brute force attack over a character set.
    max_len > 6 with large charsets will be very slow — warn the user.
    Returns number cracked.
    """
    cracked_count = 0
    uncracked     = [r for r in records if not r.is_cracked()]

    if not uncracked:
        return 0

    chars = CHARSETS.get(charset, charset)  # allow custom charset string

    # Warn if scope is large
    total_candidates = sum(len(chars) ** l for l in range(min_len, max_len + 1))
    if total_candidates > 10_000_000:
        print(
            f"\n  [WARN] Brute force scope: {total_candidates:,} candidates "
            f"(charset={charset!r}, max_len={max_len}). This may take a long time."
        )

    for length in range(min_len, max_len + 1):
        for combo in itertools.product(chars, repeat=length):
            candidate = "".join(combo)

            if progress:
                progress.tick()

            for record in uncracked[:]:
                if record.is_cracked():
                    continue
                if record.verify(candidate):
                    record.plaintext  = candidate
                    record.cracked_by = "bruteforce"
                    cracked_count    += 1
                    if progress:
                        progress.mark_cracked()
                    uncracked.remove(record)
                    if on_crack:
                        on_crack(record)
                    if not uncracked:
                        return cracked_count

    return cracked_count


# ─────────────────────────────────────────────
# Orchestrator
# ─────────────────────────────────────────────

class CrackSession:
    """
    Manages a full cracking session across multiple attack modes.
    Runs dictionary → mutation → brute force in sequence,
    skipping modes that have no remaining uncracked hashes.
    """

    def __init__(
        self,
        records: list[HashRecord],
        wordlist_path: str = None,
        modes: list = None,
        mutation_rules: list = None,
        brute_charset: str = "alphanum",
        brute_max_len: int = 5,
        silent: bool = False,
        on_crack: Callable = None
    ):
        self.records         = records
        self.wordlist_path   = wordlist_path
        self.modes           = modes or ["dictionary", "mutation", "bruteforce"]
        self.mutation_rules  = mutation_rules
        self.brute_charset   = brute_charset
        self.brute_max_len   = brute_max_len
        self.silent          = silent
        self.on_crack        = on_crack

        self.progress        = Progress(len(records), silent=silent)
        self.session_log     = []   # list of (mode, cracked_count, elapsed)

    def run(self) -> dict:
        """
        Run all configured attack modes in sequence.
        Returns summary dict.
        """
        start = time.time()

        if not self.silent:
            print(f"\n  Target hashes : {len(self.records)}")
            fmt_counts = {}
            for r in self.records:
                fmt_counts[r.fmt] = fmt_counts.get(r.fmt, 0) + 1
            for fmt, count in fmt_counts.items():
                print(f"  Hash format   : {fmt} ({count})")
            print()

        for mode in self.modes:
            uncracked = [r for r in self.records if not r.is_cracked()]
            if not uncracked:
                break

            if not self.silent:
                print(f"  ── Mode: {mode.upper()} ({len(uncracked)} hashes remaining)")

            mode_start   = time.time()
            mode_cracked = 0

            if mode == "dictionary":
                if not self.wordlist_path:
                    if not self.silent:
                        print("  [SKIP] No wordlist specified for dictionary mode")
                    continue
                mode_cracked = dictionary_attack(
                    self.records, self.wordlist_path,
                    self.progress, self.on_crack
                )

            elif mode == "mutation":
                if not self.wordlist_path:
                    if not self.silent:
                        print("  [SKIP] No wordlist specified for mutation mode")
                    continue
                mode_cracked = mutation_attack(
                    self.records, self.wordlist_path,
                    self.progress, self.mutation_rules, self.on_crack
                )

            elif mode == "bruteforce":
                mode_cracked = brute_force_attack(
                    self.records,
                    charset=self.brute_charset,
                    min_len=1,
                    max_len=self.brute_max_len,
                    progress=self.progress,
                    on_crack=self.on_crack
                )

            mode_elapsed = time.time() - mode_start
            self.session_log.append((mode, mode_cracked, mode_elapsed))

            if not self.silent:
                print(f"  ── {mode}: cracked {mode_cracked} in {mode_elapsed:.1f}s")

        self.progress.done()
        total_elapsed = time.time() - start

        cracked   = [r for r in self.records if r.is_cracked()]
        uncracked = [r for r in self.records if not r.is_cracked()]

        return {
            "total":          len(self.records),
            "cracked":        len(cracked),
            "uncracked":      len(uncracked),
            "crack_rate":     len(cracked) / len(self.records) * 100 if self.records else 0,
            "total_attempts": self.progress.attempts,
            "elapsed_s":      total_elapsed,
            "attempts_per_s": int(self.progress.attempts / total_elapsed) if total_elapsed else 0,
            "mode_log":       self.session_log,
            "records":        self.records,
        }
