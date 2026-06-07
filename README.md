# Password Auditor & Hash Cracker

A modular Python tool for cracking password hashes using dictionary, rule-based mutation, and brute force attacks — then auditing the cracked passwords for strength and policy violations.

Integrates directly with [privesc-checker](https://github.com/you/privesc-checker) loot output to automatically pull hashes from discovered credential files on a target system.

Zero external dependencies (stdlib only). Python 3.10+.

---

## Features

- **Dictionary attack** — single-pass wordlist cracking optimised for multiple hashes
- **Rule-based mutation** — 13 mutation rules (leet substitution, suffix/prefix appending, case variants, year injection, keyboard walks, and more)
- **Brute force** — configurable charset and max length with scope warning
- **Multi-format support** — MD5, SHA1, SHA256, SHA512, SHA512-crypt (`$6$`), MD5-crypt (`$1$`), SHA256-crypt (`$5$`), bcrypt (`$2*$`)
- **Shadow file parsing** — ingests `/etc/shadow` format directly, skips locked accounts
- **loot.json integration** — reads privesc-checker output and extracts hash sources automatically
- **Password strength audit** — entropy scoring, pattern detection, policy violation reporting
- **Four output formats** — terminal (ANSI), Markdown, JSON, plain text

---

## Installation

```bash
git clone https://github.com/you/password-auditor
cd password-auditor
python3 main.py --help
```

For shadow-style hashes (`$6$`, `$1$`, `$5$`, `$2*$`), the tool uses Python's `crypt` module (stdlib on Linux). On Python 3.13+ where `crypt` was removed, install `passlib`:

```bash
pip install passlib
```

---

## Usage

```bash
# Crack a hash file (auto-detects rockyou.txt)
python3 main.py --hashfile hashes.txt

# Specify wordlist explicitly
python3 main.py --hashfile hashes.txt --wordlist /usr/share/wordlists/rockyou.txt

# Crack /etc/shadow directly
python3 main.py --hashfile /etc/shadow --wordlist rockyou.txt

# Load hashes from privesc-checker loot output (pipeline integration)
python3 main.py --from-loot /tmp/loot.json --wordlist rockyou.txt

# Crack inline hashes
python3 main.py --hashes 5f4dcc3b5aa765d61d8327deb882cf99 098f6bcd4621d373cade4e832627b4f6

# All three modes
python3 main.py --hashfile shadow.txt --wordlist rockyou.txt \
                --modes dictionary mutation bruteforce

# Brute force digits only, up to length 8
python3 main.py --hashfile hashes.txt --modes bruteforce \
                --brute-charset digits --brute-max-len 8

# Output formats
python3 main.py --hashfile hashes.txt --wordlist rockyou.txt --output markdown
python3 main.py --hashfile hashes.txt --wordlist rockyou.txt --output json
python3 main.py --hashfile hashes.txt --wordlist rockyou.txt \
                --output markdown --outfile report.md

# Generate a test hash file (20 MD5 hashes with known plaintexts)
python3 main.py --generate-test-hashes --test-count 20 --test-format md5

# List available mutation rules
python3 main.py --list-rules
```

---

## Pipeline: privesc-checker → password-auditor

The two tools are designed to work together via the loot JSON output:

```bash
# Step 1: Run privesc-checker, save loot findings
python3 privesc-checker/main.py --checks loot world_writable \
                                --output json \
                                --outfile /tmp/loot.json

# Step 2: Feed directly into password-auditor
python3 password-auditor/main.py --from-loot /tmp/loot.json \
                                 --wordlist rockyou.txt \
                                 --modes dictionary mutation \
                                 --output markdown \
                                 --outfile /tmp/crack_report.md
```

The auditor scans the loot JSON for:
- `/etc/shadow` paths in world-writable findings
- Credential files containing hash patterns
- Any path matching shadow/passwd keywords

---

## Mutation Rules

| Rule | Description | Default |
|------|-------------|---------|
| `capitalise` | First letter uppercase | ✅ |
| `uppercase` | All caps | ✅ |
| `lowercase` | All lowercase | ✅ |
| `toggle_case` | Alternating case (hElLo) | ✅ |
| `reverse` | Reverse the word | ✅ |
| `duplicate` | WordWord | ✅ |
| `suffix` | Append common suffixes (123, !, 2024) | ✅ |
| `prefix` | Prepend common prefixes | ✅ |
| `leet` | Leet substitutions (a→@, e→3, s→$) | ✅ |
| `year` | Append years 1970–2025 | ✅ |
| `special_wrap` | Wrap in special chars | ✅ |
| `title_case` | Title Case | ✅ |
| `numbers` | Append 0–999 (off — large output) | ❌ |

---

## Hash Formats Supported

| Format | Example prefix | Notes |
|--------|---------------|-------|
| MD5 | `5f4dcc3b...` | 32-char hex |
| SHA1 | `5baa61e4...` | 40-char hex |
| SHA256 | `5e884898...` | 64-char hex |
| SHA512 | `b109f3bb...` | 128-char hex |
| MD5-crypt | `$1$...` | Linux shadow |
| SHA256-crypt | `$5$...` | Linux shadow |
| SHA512-crypt | `$6$...` | Linux shadow (modern default) |
| bcrypt | `$2b$...` | Requires passlib on Python 3.13+ |

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Nothing cracked |
| `1` | Some hashes cracked |
| `2` | ≥50% crack rate — significant finding |

---

## Architecture

```
password-auditor/
├── main.py                  # Entry point, CLI, test generator
├── auditor/
│   ├── __init__.py
│   ├── hashes.py            # Hash identification, parsing, loaders
│   ├── mutations.py         # Rule-based mutation engine (13 rules)
│   ├── cracker.py           # Dictionary, mutation, brute force engines
│   ├── auditor.py           # Strength scoring, policy checker, batch analysis
│   └── report.py            # Terminal, Markdown, JSON, txt renderers
├── wordlists/               # Drop rockyou.txt here
└── output/                  # Reports land here
```

---

## Validation

Tested against a 1,000-hash MD5 test set generated from SAMPLE_PASSWORDS:

```bash
python3 main.py --generate-test-hashes --test-count 1000
python3 main.py --hashfile test_hashes_md5_1000.txt \
                --wordlist /usr/share/wordlists/rockyou.txt \
                --modes dictionary mutation
```

Expected: >90% crack rate with dictionary mode alone (passwords are from a known weak list). Mutation mode catches capitalised/suffixed variants.

---

## Ethical Use

For use on:
- Systems you own
- CTF and lab environments (HackTheBox, TryHackMe, DVWA)
- Authorised penetration testing engagements

Handle all cracked credentials responsibly. Do not use on systems you do not own or have explicit written authorisation to test.
