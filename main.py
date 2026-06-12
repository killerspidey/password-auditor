#!/usr/bin/env python3
"""
Password Auditor & Hash Cracker
================================
Cracks password hashes via dictionary, rule-based mutation, and brute force,
then audits cracked passwords for strength and policy violations.

Integrates with privesc-checker loot JSON to identify hash sources on target.

Usage:
  python3 main.py --hashfile hashes.txt --wordlist rockyou.txt
  python3 main.py --from-loot loot.json --wordlist rockyou.txt
  python3 main.py --hashes 5f4dcc3b5aa765d61d8327deb882cf99
  python3 main.py --hashfile shadow.txt --modes dictionary mutation bruteforce
  python3 main.py --hashfile shadow.txt --session crack.json        # checkpoint
  python3 main.py --hashfile shadow.txt --session crack.json        # resume
  python3 main.py --show crack.json                                 # show results
  python3 main.py --generate-test-hashes --count 20
"""

import argparse
import sys
import os
import hashlib
import random
import json
from pathlib import Path
from datetime import datetime

from auditor.hashes    import (load_hash_file, load_from_loot_json,
                               load_inline_hashes, wordlist_line_count,
                               warn_crypt_missing, check_crypt_support)
from auditor.cracker   import CrackSession, CHARSETS, brute_force_scope
from auditor.auditor   import analyse_cracked, DEFAULT_POLICY
from auditor.mutations import MutationEngine, DEFAULT_RULES, ALL_RULES
from auditor.report    import render_terminal, render_markdown, render_json, render_txt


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
    chosen = random.sample(SAMPLE_PASSWORDS * ((count // len(SAMPLE_PASSWORDS)) + 1), count)
    lines  = []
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
    return path


# ─────────────────────────────────────────────
# Show results from checkpoint/session JSON
# ─────────────────────────────────────────────

def show_session(session_path: str, output_fmt: str) -> None:
    """
    Load a saved session JSON and display cracked results without re-cracking.
    """
    if not os.path.exists(session_path):
        print(f"[ERROR] Session file not found: {session_path}")
        sys.exit(1)

    try:
        with open(session_path, "r") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[ERROR] Cannot read session file: {e}")
        sys.exit(1)

    cracked_entries = data.get("cracked", [])
    if not cracked_entries:
        print("  No cracked hashes in session file.")
        sys.exit(0)

    print(f"\n  Session: {session_path}")
    print(f"  Saved  : {datetime.fromtimestamp(data.get('timestamp', 0)).strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Mode   : {data.get('mode', 'unknown')}")
    print(f"  Cracked: {len(cracked_entries)}")
    print()

    for entry in cracked_entries:
        user = f"[{entry['username']}] " if entry.get("username") else ""
        h    = entry.get("hash", "")[:20]
        pw   = entry.get("plaintext", "")
        by   = entry.get("cracked_by", "")
        print(f"  {user}{h}... → {pw} ({by})")

    print()


# ─────────────────────────────────────────────
# Wordlist auto-detection
# ─────────────────────────────────────────────

COMMON_WORDLIST_PATHS = [
    "/usr/share/wordlists/rockyou.txt",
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

    # Input
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--hashfile",  metavar="FILE",
                        help="Hash file (plain, user:hash, or /etc/shadow format)")
    source.add_argument("--from-loot", metavar="LOOT_JSON",
                        help="Load hash sources from privesc-checker loot JSON")
    source.add_argument("--hashes",    nargs="+", metavar="HASH",
                        help="Inline hashes on command line")
    source.add_argument("--generate-test-hashes", action="store_true",
                        help="Generate test hash file and exit")
    source.add_argument("--show",      metavar="SESSION_JSON",
                        help="Show cracked results from a saved session file without re-cracking")

    # Wordlist
    parser.add_argument("--wordlist",  metavar="FILE",
                        help="Wordlist for dictionary/mutation (default: auto-detect rockyou.txt)")

    # Attack modes
    parser.add_argument("--modes", nargs="+",
                        choices=["dictionary", "mutation", "bruteforce"],
                        default=["dictionary", "mutation"],
                        help="Attack modes in order (default: dictionary mutation)")
    parser.add_argument("--mutation-rules", nargs="+",
                        choices=[name for name, _, _ in ALL_RULES],
                        default=DEFAULT_RULES, metavar="RULE")
    parser.add_argument("--brute-charset", choices=list(CHARSETS.keys()),
                        default="alphanum")
    parser.add_argument("--brute-max-len", type=int, default=5,
                        help="Max length for brute force (default: 5)")

    # Session / checkpoint
    parser.add_argument("--session", metavar="FILE",
                        help="Session file for checkpoint/resume. "
                             "If file exists, resumes from last position.")

    # Output
    parser.add_argument("--output",  choices=["terminal", "json", "txt", "markdown"],
                        default="terminal")
    parser.add_argument("--outfile", metavar="FILE",
                        help="Write report to file")

    # Misc
    parser.add_argument("--test-count",  type=int, default=20)
    parser.add_argument("--test-format", choices=["md5", "sha1", "sha256"], default="md5")
    parser.add_argument("--silent",      action="store_true",
                        help="Suppress progress output")
    parser.add_argument("--list-rules",  action="store_true",
                        help="List available mutation rules and exit")
    parser.add_argument("--yes",         action="store_true",
                        help="Skip brute force scope confirmation prompt")

    args = parser.parse_args()

    # ── Show session results
    if args.show:
        show_session(args.show, args.output)
        sys.exit(0)

    # ── Generate test hashes
    if args.generate_test_hashes:
        generate_test_hashes(args.test_count, args.test_format, args.outfile)
        sys.exit(0)

    # ── List rules
    if args.list_rules:
        print("\nAvailable mutation rules:")
        for name, fn, default in ALL_RULES:
            status = "[ON] " if default else "[off]"
            doc    = (fn.__doc__ or "").strip().split("\n")[0]
            print(f"  {status} {name:<20} {doc}")
        print()
        sys.exit(0)

    # ── Load hashes
    records         = []
    suggested_paths = []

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
            print(f"  Scanning loot JSON: {args.from_loot}")
        records, suggested_paths = load_from_loot_json(args.from_loot)

        # Always show suggested paths — even if we couldn't load them locally
        if suggested_paths and not args.silent:
            print(f"\n  Hash sources identified in loot ({len(suggested_paths)} paths):")
            for p in suggested_paths:
                exists = "✓ accessible" if os.path.exists(p) else "✗ not accessible on this machine"
                print(f"    {p} [{exists}]")
            if not records:
                print(
                    "\n  [INFO] No hashes loaded locally. If running on attacker machine,\n"
                    "  exfiltrate the paths above from the target and pass via --hashfile:\n"
                    f"    scp target:{suggested_paths[0]} ./shadow.txt\n"
                    f"    python3 main.py --hashfile shadow.txt --wordlist rockyou.txt\n"
                )
                sys.exit(0)

    elif args.hashes:
        records = load_inline_hashes(args.hashes)
        if not args.silent:
            print(f"  Loaded {len(records)} inline hashes")

    else:
        parser.print_help()
        sys.exit(1)

    if not records:
        print("[ERROR] No crackable hashes loaded.")
        sys.exit(1)

    # ── Filter unknown formats
    unknown = [r for r in records if r.fmt == "unknown"]
    records = [r for r in records if r.fmt != "unknown"]
    if unknown and not args.silent:
        print(f"  [WARN] Skipped {len(unknown)} unrecognised hash(es)")

    # ── Crypt dependency check
    fmt_list = list({r.fmt for r in records})
    warn_crypt_missing(fmt_list)

    # ── Resolve wordlist
    wordlist = args.wordlist
    if not wordlist and any(m in args.modes for m in ("dictionary", "mutation")):
        wordlist = find_wordlist()
        if wordlist and not args.silent:
            print(f"  Auto-detected wordlist: {wordlist}")
        elif not wordlist and not args.silent:
            print("  [WARN] No wordlist found. Dictionary/mutation modes will be skipped.")
            print("         Use --wordlist to specify one, or drop rockyou.txt in ./wordlists/")

    # ── Wordlist stats
    if wordlist and not args.silent:
        wc = wordlist_line_count(wordlist)
        if wc:
            print(f"  Wordlist size  : {wc:,} words")

    # ── Brute force scope check BEFORE starting
    if "bruteforce" in args.modes and not args.yes:
        scope = brute_force_scope(args.brute_charset, 1, args.brute_max_len)
        if scope > 10_000_000:
            print(
                f"\n  [WARN] Brute force scope: {scope:,} candidates\n"
                f"         charset={args.brute_charset}, max_len={args.brute_max_len}\n"
                f"         This may take a long time.\n"
                f"  Continue? [y/N] ",
                end="", flush=True
            )
            answer = input().strip().lower()
            if answer != "y":
                print("  Aborted.")
                sys.exit(0)

    # ── Crack
    print()

    def on_crack(record):
        if not args.silent:
            user = f"[{record.username}] " if record.username else ""
            print(f"\r  {user}{record.hash_str[:20]}... → {record.plaintext} "
                  f"({record.cracked_by})          ")

    session = CrackSession(
        records        = records,
        wordlist_path  = wordlist,
        modes          = args.modes,
        mutation_rules = args.mutation_rules,
        brute_charset  = args.brute_charset,
        brute_max_len  = args.brute_max_len,
        silent         = args.silent,
        on_crack       = on_crack,
        session_file   = args.session,
    )

    result = session.run()
    audit  = analyse_cracked(records)

    # ── Render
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

    rate = result["crack_rate"]
    sys.exit(2 if rate >= 50 else 1 if rate > 0 else 0)


if __name__ == "__main__":
    main()
