#!/usr/bin/env python3
"""
Password Auditor & Hash Cracker
================================
Cracks password hashes using dictionary, rule-based mutation, and brute force
attacks, then audits cracked passwords for strength and policy violations.

Integrates with privesc-checker loot output to automatically pull hashes
from discovered credential files on a target system.

Usage:
  # Crack a hash file
  python3 main.py --hashfile hashes.txt --wordlist /usr/share/wordlists/rockyou.txt

  # Crack hashes from privesc-checker loot output
  python3 main.py --from-loot /tmp/loot.json --wordlist rockyou.txt

  # Crack inline hashes
  python3 main.py --hashes 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist rockyou.txt

  # Full pipeline: all modes, markdown report
  python3 main.py --hashfile shadow.txt --wordlist rockyou.txt \\
                  --modes dictionary mutation bruteforce \\
                  --output markdown --outfile report.md

  # Brute force only, digits up to length 6
  python3 main.py --hashfile hashes.txt --modes bruteforce \\
                  --brute-charset digits --brute-max-len 6

  # Generate a test hash file for practice
  python3 main.py --generate-test-hashes --count 20
"""

import argparse
import sys
import os
import hashlib
import random
from pathlib import Path
from datetime import datetime

from auditor.hashes   import load_hash_file, load_from_loot_json, load_inline_hashes, HashRecord
from auditor.cracker  import CrackSession, CHARSETS
from auditor.auditor  import analyse_cracked, DEFAULT_POLICY
from auditor.mutations import MutationEngine, DEFAULT_RULES, ALL_RULES
from auditor.report   import render_terminal, render_markdown, render_json, render_txt


# ─────────────────────────────────────────────
# Test hash generator
# ─────────────────────────────────────────────

SAMPLE_PASSWORDS = [
    "password", "123456", "password1", "qwerty", "letmein",
    "monkey", "dragon", "master", "sunshine", "princess",
    "admin", "welcome", "shadow", "superman", "michael",
    "Password1", "P@ssw0rd", "Tr0ub4dor&3", "correct-horse",
    "abc123", "iloveyou", "1234567", "football", "login",
    "starwars", "hello123", "hunter2", "trustno1", "baseball",
]


def generate_test_hashes(count: int, fmt: str = "md5", outfile: str = None) -> str:
    """Generate a test hash file with known plaintexts for validation."""
    lines  = []
    chosen = random.sample(SAMPLE_PASSWORDS * ((count // len(SAMPLE_PASSWORDS)) + 1), count)

    for i, pw in enumerate(chosen):
        username = f"user{i+1:03d}"
        if fmt == "md5":
            h = hashlib.md5(pw.encode()).hexdigest()
        elif fmt == "sha1":
            h = hashlib.sha1(pw.encode()).hexdigest()
        elif fmt == "sha256":
            h = hashlib.sha256(pw.encode()).hexdigest()
        else:
            h = hashlib.md5(pw.encode()).hexdigest()
        lines.append(f"{username}:{h}")

    content = "\n".join(lines) + "\n"
    path    = outfile or f"test_hashes_{fmt}_{count}.txt"

    with open(path, "w") as f:
        f.write(content)

    print(f"  Generated {count} {fmt.upper()} hashes → {path}")
    print(f"  Plaintexts are from the SAMPLE_PASSWORDS list in main.py")
    print(f"  Use with: python3 main.py --hashfile {path} --wordlist <rockyou.txt>")
    return path


# ─────────────────────────────────────────────
# Wordlist finder
# ─────────────────────────────────────────────

COMMON_WORDLIST_PATHS = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
    "/opt/wordlists/rockyou.txt",
    "./wordlists/rockyou.txt",
    "./rockyou.txt",
]


def find_wordlist() -> str | None:
    for path in COMMON_WORDLIST_PATHS:
        if os.path.exists(path):
            return path
    return None


# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Password Auditor & Hash Cracker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )

    # Input sources
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--hashfile",
        metavar="FILE",
        help="Hash file to crack (plain hashes, user:hash, or /etc/shadow format)"
    )
    source.add_argument(
        "--from-loot",
        metavar="LOOT_JSON",
        help="Load hashes from privesc-checker loot JSON output"
    )
    source.add_argument(
        "--hashes",
        nargs="+",
        metavar="HASH",
        help="One or more hashes to crack directly on the command line"
    )
    source.add_argument(
        "--generate-test-hashes",
        action="store_true",
        help="Generate a test hash file for practice and exit"
    )

    # Wordlist
    parser.add_argument(
        "--wordlist",
        metavar="FILE",
        help="Wordlist for dictionary/mutation attacks (default: auto-detect rockyou.txt)"
    )

    # Attack modes
    parser.add_argument(
        "--modes",
        nargs="+",
        choices=["dictionary", "mutation", "bruteforce"],
        default=["dictionary", "mutation"],
        help="Attack modes to run in order (default: dictionary mutation)"
    )
    parser.add_argument(
        "--mutation-rules",
        nargs="+",
        choices=[name for name, _, _ in ALL_RULES],
        default=DEFAULT_RULES,
        metavar="RULE",
        help=f"Mutation rules to apply (default: all enabled rules)"
    )
    parser.add_argument(
        "--brute-charset",
        choices=list(CHARSETS.keys()),
        default="alphanum",
        help="Character set for brute force (default: alphanum)"
    )
    parser.add_argument(
        "--brute-max-len",
        type=int,
        default=5,
        help="Max password length for brute force (default: 5 — be careful above 6)"
    )

    # Output
    parser.add_argument(
        "--output",
        choices=["terminal", "json", "txt", "markdown"],
        default="terminal",
        help="Output format (default: terminal)"
    )
    parser.add_argument(
        "--outfile",
        metavar="FILE",
        help="Write report to file"
    )

    # Misc
    parser.add_argument(
        "--test-count",
        type=int,
        default=20,
        help="Number of test hashes to generate (used with --generate-test-hashes)"
    )
    parser.add_argument(
        "--test-format",
        choices=["md5", "sha1", "sha256"],
        default="md5",
        help="Hash format for test generation"
    )
    parser.add_argument(
        "--silent",
        action="store_true",
        help="Suppress progress output (useful when piping)"
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List available mutation rules and exit"
    )

    args = parser.parse_args()

    # ── Generate test hashes
    if args.generate_test_hashes:
        generate_test_hashes(
            count=args.test_count,
            fmt=args.test_format,
            outfile=args.outfile
        )
        sys.exit(0)

    # ── List rules
    if args.list_rules:
        print("\nAvailable mutation rules:")
        for name, fn, default in ALL_RULES:
            status = "[ON] " if default else "[off]"
            print(f"  {status} {name:<20} {fn.__doc__ or ''}")
        print()
        sys.exit(0)

    # ── Load hashes
    records = []

    if args.hashfile:
        if not os.path.exists(args.hashfile):
            print(f"[ERROR] Hash file not found: {args.hashfile}")
            sys.exit(1)
        records = load_hash_file(args.hashfile)
        if not args.silent:
            print(f"  Loaded {len(records)} hashes from {args.hashfile}")

    elif args.from_loot:
        if not os.path.exists(args.from_loot):
            print(f"[ERROR] Loot JSON not found: {args.from_loot}")
            sys.exit(1)
        if not args.silent:
            print(f"  Loading hashes from privesc-checker loot: {args.from_loot}")
        records = load_from_loot_json(args.from_loot)

    elif args.hashes:
        records = load_inline_hashes(args.hashes)
        if not args.silent:
            print(f"  Loaded {len(records)} inline hashes")

    else:
        parser.print_help()
        sys.exit(1)

    if not records:
        print("[ERROR] No crackable hashes loaded. Check input format.")
        sys.exit(1)

    # Filter out unknown formats
    unknown = [r for r in records if r.fmt == "unknown"]
    records = [r for r in records if r.fmt != "unknown"]
    if unknown and not args.silent:
        print(f"  [WARN] Skipped {len(unknown)} unrecognised hash format(s)")

    # ── Resolve wordlist
    wordlist = args.wordlist
    if not wordlist and any(m in args.modes for m in ("dictionary", "mutation")):
        wordlist = find_wordlist()
        if wordlist and not args.silent:
            print(f"  Auto-detected wordlist: {wordlist}")
        elif not wordlist:
            print("  [WARN] No wordlist found. Dictionary/mutation modes will be skipped.")
            print("         Specify with --wordlist or install rockyou.txt")

    # ── Run crack session
    def on_crack(record):
        if not args.silent:
            user = f"[{record.username}] " if record.username else ""
            print(f"\r  {user}{record.hash_str[:20]}... → {record.plaintext} "
                  f"({record.cracked_by})          ")

    session = CrackSession(
        records         = records,
        wordlist_path   = wordlist,
        modes           = args.modes,
        mutation_rules  = args.mutation_rules,
        brute_charset   = args.brute_charset,
        brute_max_len   = args.brute_max_len,
        silent          = args.silent,
        on_crack        = on_crack,
    )

    result = session.run()

    # ── Audit cracked passwords
    audit = analyse_cracked(records)

    # ── Render report
    if args.output == "json":
        output = render_json(result, audit)
    elif args.output == "markdown":
        output = render_markdown(result, audit)
    elif args.output == "txt":
        output = render_txt(result, audit)
    else:
        output = render_terminal(result, audit)

    if args.outfile:
        os.makedirs(os.path.dirname(os.path.abspath(args.outfile)), exist_ok=True)
        with open(args.outfile, "w") as f:
            f.write(output)
        if not args.silent:
            print(f"\n  Report saved to: {args.outfile}")
    else:
        print(output)

    # Exit code
    rate = result["crack_rate"]
    if rate >= 50:
        sys.exit(2)   # High crack rate — significant finding
    elif rate > 0:
        sys.exit(1)   # Some cracked
    else:
        sys.exit(0)   # Nothing cracked


if __name__ == "__main__":
    main()
