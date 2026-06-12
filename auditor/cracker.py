"""
cracker.py - Core cracking engine with session checkpoint/resume support.
Supports dictionary, mutation, and brute force modes.
"""

import itertools
import string
import time
import os
import sys
import json
from typing import Callable

from .hashes import HashRecord
from .mutations import MutationEngine


# ─────────────────────────────────────────────
# Progress tracker
# ─────────────────────────────────────────────

class Progress:
    def __init__(self, total_hashes: int, silent: bool = False):
        self.total_hashes = total_hashes
        self.cracked      = 0
        self.attempts     = 0
        self.start_time   = time.time()
        self.silent       = silent
        self._last_print  = 0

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
        sys.stdout.write(
            f"\r  [{self.cracked}/{self.total_hashes} cracked | "
            f"{self.attempts:,} attempts | {rate:,}/s | {pct:.1f}%]   "
        )
        sys.stdout.flush()

    def done(self):
        if not self.silent:
            self._print()
            print()

    def elapsed(self) -> float:
        return time.time() - self.start_time


# ─────────────────────────────────────────────
# Session checkpoint
# ─────────────────────────────────────────────

class SessionCheckpoint:
    """
    Saves and restores crack session progress to a JSON file.
    Allows resuming interrupted sessions against large wordlists.

    Checkpoint format:
    {
      "session_id": str,
      "wordlist":   str,
      "mode":       str,
      "last_word":  str,          # last word processed — resume from here
      "cracked":    [{hash, plaintext, cracked_by, username, source}, ...]
    }
    """

    def __init__(self, path: str):
        self.path = path

    def exists(self) -> bool:
        return os.path.exists(self.path)

    def save(self, session_id: str, wordlist: str, mode: str,
             last_word: str, cracked_records: list) -> None:
        data = {
            "session_id": session_id,
            "wordlist":   wordlist,
            "mode":       mode,
            "last_word":  last_word,
            "timestamp":  time.time(),
            "cracked": [
                {
                    "hash":       r.hash_str,
                    "plaintext":  r.plaintext,
                    "cracked_by": r.cracked_by,
                    "username":   r.username,
                    "source":     r.source_file,
                    "fmt":        r.fmt,
                }
                for r in cracked_records if r.is_cracked()
            ]
        }
        with open(self.path, "w") as f:
            json.dump(data, f, indent=2)

    def load(self) -> dict:
        try:
            with open(self.path, "r") as f:
                return json.load(f)
        except Exception as e:
            print(f"  [WARN] Could not load checkpoint {self.path}: {e}")
            return {}

    def restore_cracked(self, records: list, checkpoint: dict) -> int:
        """
        Apply checkpoint cracked results back onto record list.
        Returns number restored.
        """
        restored  = 0
        cracked_map = {entry["hash"]: entry for entry in checkpoint.get("cracked", [])}
        for record in records:
            if record.hash_str in cracked_map and not record.is_cracked():
                entry            = cracked_map[record.hash_str]
                record.plaintext  = entry["plaintext"]
                record.cracked_by = entry["cracked_by"]
                restored         += 1
        return restored

    def delete(self) -> None:
        try:
            os.remove(self.path)
        except Exception:
            pass


# ─────────────────────────────────────────────
# Dictionary attack
# ─────────────────────────────────────────────

def dictionary_attack(
    records: list,
    wordlist_path: str,
    progress: Progress,
    on_crack: Callable = None,
    resume_from: str = None,
    checkpoint: SessionCheckpoint = None,
    checkpoint_interval: int = 50_000,
) -> int:
    """
    Single-pass dictionary attack with optional resume support.
    resume_from: last word from a previous checkpoint — skip until we see it.
    """
    cracked_count = 0
    uncracked     = [r for r in records if not r.is_cracked()]
    if not uncracked:
        return 0
    if not os.path.exists(wordlist_path):
        print(f"\n  [ERROR] Wordlist not found: {wordlist_path}")
        return 0

    resuming      = resume_from is not None
    last_word     = None
    words_since_ckpt = 0

    try:
        with open(wordlist_path, "r", errors="ignore") as f:
            for line in f:
                word = line.rstrip("\n")
                if not word:
                    continue

                # Resume: skip words until we reach the checkpoint word
                if resuming:
                    if word == resume_from:
                        resuming = False
                    continue

                last_word = word
                words_since_ckpt += 1
                progress.tick()

                for record in uncracked[:]:
                    if record.is_cracked():
                        continue
                    if record.verify(word):
                        record.plaintext  = word
                        record.cracked_by = "dictionary"
                        cracked_count    += 1
                        progress.mark_cracked()
                        uncracked.remove(record)
                        if on_crack:
                            on_crack(record)
                        if not uncracked:
                            if checkpoint:
                                checkpoint.save("session", wordlist_path, "dictionary",
                                                last_word, records)
                            return cracked_count

                # Periodic checkpoint save
                if checkpoint and words_since_ckpt >= checkpoint_interval:
                    checkpoint.save("session", wordlist_path, "dictionary",
                                    last_word, records)
                    words_since_ckpt = 0

    except Exception as e:
        print(f"\n  [ERROR] Dictionary attack failed: {e}")

    if checkpoint and last_word:
        checkpoint.save("session", wordlist_path, "dictionary", last_word, records)

    return cracked_count


# ─────────────────────────────────────────────
# Mutation attack
# ─────────────────────────────────────────────

def mutation_attack(
    records: list,
    wordlist_path: str,
    progress: Progress,
    rules: list = None,
    on_crack: Callable = None,
    resume_from: str = None,
    checkpoint: SessionCheckpoint = None,
    checkpoint_interval: int = 10_000,
) -> int:
    """
    Rule-based mutation attack with checkpoint support.
    Memory-safe: per-word dedup only (no global seen set).
    """
    cracked_count = 0
    uncracked     = [r for r in records if not r.is_cracked()]
    if not uncracked:
        return 0
    if not os.path.exists(wordlist_path):
        print(f"\n  [ERROR] Wordlist not found: {wordlist_path}")
        return 0

    engine        = MutationEngine(rules=rules)
    resuming      = resume_from is not None
    last_word     = None
    words_since_ckpt = 0

    try:
        with open(wordlist_path, "r", errors="ignore") as f:
            for line in f:
                base_word = line.strip()
                if not base_word:
                    continue

                if resuming:
                    if base_word == resume_from:
                        resuming = False
                    continue

                last_word = base_word
                words_since_ckpt += 1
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

                if checkpoint and words_since_ckpt >= checkpoint_interval:
                    checkpoint.save("session", wordlist_path, "mutation",
                                    last_word, records)
                    words_since_ckpt = 0

    except Exception as e:
        print(f"\n  [ERROR] Mutation attack failed: {e}")

    if checkpoint and last_word:
        checkpoint.save("session", wordlist_path, "mutation", last_word, records)

    return cracked_count


# ─────────────────────────────────────────────
# Brute force
# ─────────────────────────────────────────────

CHARSETS = {
    "digits":    string.digits,
    "lowercase": string.ascii_lowercase,
    "uppercase": string.ascii_uppercase,
    "alpha":     string.ascii_letters,
    "alphanum":  string.ascii_letters + string.digits,
    "printable": string.printable.strip(),
    "common":    string.ascii_lowercase + string.digits + "!@#$",
}


def brute_force_scope(charset: str, min_len: int, max_len: int) -> int:
    """Return total candidate count for a brute force run."""
    chars = CHARSETS.get(charset, charset)
    return sum(len(chars) ** l for l in range(min_len, max_len + 1))


def brute_force_attack(
    records: list,
    charset: str = "alphanum",
    min_len: int = 1,
    max_len: int = 5,
    progress: Progress = None,
    on_crack: Callable = None,
) -> int:
    cracked_count = 0
    uncracked     = [r for r in records if not r.is_cracked()]
    if not uncracked:
        return 0

    chars = CHARSETS.get(charset, charset)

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
    Supports checkpoint/resume for interrupted sessions.
    """

    def __init__(
        self,
        records: list,
        wordlist_path: str = None,
        modes: list = None,
        mutation_rules: list = None,
        brute_charset: str = "alphanum",
        brute_max_len: int = 5,
        silent: bool = False,
        on_crack: Callable = None,
        session_file: str = None,
    ):
        self.records        = records
        self.wordlist_path  = wordlist_path
        self.modes          = modes or ["dictionary", "mutation"]
        self.mutation_rules = mutation_rules
        self.brute_charset  = brute_charset
        self.brute_max_len  = brute_max_len
        self.silent         = silent
        self.on_crack       = on_crack
        self.progress       = Progress(len(records), silent=silent)
        self.session_log    = []
        self.checkpoint     = SessionCheckpoint(session_file) if session_file else None

    def _restore_checkpoint(self) -> dict:
        """Load checkpoint and restore cracked state. Returns checkpoint data."""
        if not self.checkpoint or not self.checkpoint.exists():
            return {}
        ckpt     = self.checkpoint.load()
        restored = self.checkpoint.restore_cracked(self.records, ckpt)
        if restored and not self.silent:
            print(f"  [RESUME] Restored {restored} previously cracked hashes from checkpoint")
            self.progress.cracked = restored
        return ckpt

    def run(self) -> dict:
        import time
        start = time.time()

        ckpt = self._restore_checkpoint()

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

            mode_start = time.time()

            # Resume position from checkpoint
            resume_from = None
            if ckpt.get("mode") == mode:
                resume_from = ckpt.get("last_word")
                if resume_from and not self.silent:
                    print(f"  [RESUME] Resuming {mode} from word: {resume_from!r}")

            mode_cracked = 0

            if mode == "dictionary":
                if not self.wordlist_path:
                    if not self.silent:
                        print("  [SKIP] No wordlist for dictionary mode")
                    continue
                mode_cracked = dictionary_attack(
                    self.records, self.wordlist_path, self.progress,
                    self.on_crack, resume_from, self.checkpoint
                )

            elif mode == "mutation":
                if not self.wordlist_path:
                    if not self.silent:
                        print("  [SKIP] No wordlist for mutation mode")
                    continue
                mode_cracked = mutation_attack(
                    self.records, self.wordlist_path, self.progress,
                    self.mutation_rules, self.on_crack, resume_from, self.checkpoint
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

        # Delete checkpoint if everything cracked or session complete
        if self.checkpoint:
            all_cracked = all(r.is_cracked() for r in self.records)
            if all_cracked:
                self.checkpoint.delete()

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
