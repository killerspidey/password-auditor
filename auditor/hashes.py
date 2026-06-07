"""
hashes.py - Hash identification, parsing, and loading from multiple sources
"""

import hashlib
import re
import os
import json
from pathlib import Path


# ─────────────────────────────────────────────
# Hash format definitions
# ─────────────────────────────────────────────

HASH_FORMATS = {
    "md5": {
        "length": 32,
        "pattern": r"^[a-f0-9]{32}$",
        "fn": lambda p, s=None: hashlib.md5(p.encode()).hexdigest(),
        "label": "MD5"
    },
    "sha1": {
        "length": 40,
        "pattern": r"^[a-f0-9]{40}$",
        "fn": lambda p, s=None: hashlib.sha1(p.encode()).hexdigest(),
        "label": "SHA1"
    },
    "sha256": {
        "length": 64,
        "pattern": r"^[a-f0-9]{64}$",
        "fn": lambda p, s=None: hashlib.sha256(p.encode()).hexdigest(),
        "label": "SHA256"
    },
    "sha512": {
        "length": 128,
        "pattern": r"^[a-f0-9]{128}$",
        "fn": lambda p, s=None: hashlib.sha512(p.encode()).hexdigest(),
        "label": "SHA512"
    },
    "sha512crypt": {
        "length": None,
        "pattern": r"^\$6\$",
        "fn": None,  # requires passlib — handled separately
        "label": "SHA512-crypt ($6$)"
    },
    "md5crypt": {
        "length": None,
        "pattern": r"^\$1\$",
        "fn": None,
        "label": "MD5-crypt ($1$)"
    },
    "bcrypt": {
        "length": None,
        "pattern": r"^\$2[aby]\$",
        "fn": None,
        "label": "bcrypt ($2*$)"
    },
    "sha256crypt": {
        "length": None,
        "pattern": r"^\$5\$",
        "fn": None,
        "label": "SHA256-crypt ($5$)"
    },
    "ntlm": {
        "length": 32,
        "pattern": r"^[a-f0-9]{32}$",  # same length as MD5 — disambiguate by context
        "fn": None,  # NT hash via hashlib
        "label": "NTLM"
    },
}

# Shadow file hash prefixes
SHADOW_PREFIXES = {
    "$1$":  "md5crypt",
    "$2a$": "bcrypt",
    "$2b$": "bcrypt",
    "$2y$": "bcrypt",
    "$5$":  "sha256crypt",
    "$6$":  "sha512crypt",
}


# ─────────────────────────────────────────────
# Hash identification
# ─────────────────────────────────────────────

def identify_hash(hash_str: str) -> str:
    """
    Identify hash type from its format.
    Returns format key string or 'unknown'.
    """
    h = hash_str.strip()

    # Check shadow-style prefixed hashes first
    for prefix, fmt in SHADOW_PREFIXES.items():
        if h.startswith(prefix):
            return fmt

    # Check by length and hex pattern
    length = len(h)
    if re.match(r"^[a-f0-9]+$", h, re.IGNORECASE):
        if length == 32:
            return "md5"      # Could be NTLM — flag in context
        elif length == 40:
            return "sha1"
        elif length == 64:
            return "sha256"
        elif length == 128:
            return "sha512"

    return "unknown"


def compute_hash(password: str, fmt: str, salt: str = None) -> str | None:
    """
    Compute hash of password in given format.
    Returns hex digest string or None if format unsupported without deps.
    """
    if fmt == "md5":
        return hashlib.md5(password.encode()).hexdigest()
    elif fmt == "sha1":
        return hashlib.sha1(password.encode()).hexdigest()
    elif fmt == "sha256":
        return hashlib.sha256(password.encode()).hexdigest()
    elif fmt == "sha512":
        return hashlib.sha512(password.encode()).hexdigest()
    elif fmt == "ntlm":
        return hashlib.new("md4", password.encode("utf-16le")).hexdigest()
    elif fmt in ("sha512crypt", "md5crypt", "sha256crypt", "bcrypt"):
        return _compute_crypt_hash(password, fmt, salt)
    return None


def _compute_crypt_hash(password: str, fmt: str, full_hash: str) -> str | None:
    """
    Compute shadow-style crypt hash using crypt module (stdlib on Linux).
    full_hash is used as the salt spec (includes $X$salt$ prefix).
    """
    try:
        import crypt
        return crypt.crypt(password, full_hash)
    except ImportError:
        pass

    # Python 3.13+ removed crypt — try passlib
    try:
        if fmt == "sha512crypt":
            from passlib.hash import sha512_crypt
            return sha512_crypt.using(rounds=5000).hash(password)
        elif fmt == "md5crypt":
            from passlib.hash import md5_crypt
            return md5_crypt.hash(password)
        elif fmt == "sha256crypt":
            from passlib.hash import sha256_crypt
            return sha256_crypt.using(rounds=5000).hash(password)
        elif fmt == "bcrypt":
            from passlib.hash import bcrypt as bc
            return bc.hash(password)
    except ImportError:
        pass

    return None


def verify_crypt_hash(password: str, full_hash: str) -> bool:
    """
    Verify a password against a full shadow-style hash (salt included in hash string).
    Returns True if match.
    """
    try:
        import crypt
        return crypt.crypt(password, full_hash) == full_hash
    except ImportError:
        pass

    fmt = identify_hash(full_hash)
    try:
        if fmt == "sha512crypt":
            from passlib.hash import sha512_crypt
            return sha512_crypt.verify(password, full_hash)
        elif fmt == "md5crypt":
            from passlib.hash import md5_crypt
            return md5_crypt.verify(password, full_hash)
        elif fmt == "sha256crypt":
            from passlib.hash import sha256_crypt
            return sha256_crypt.verify(password, full_hash)
        elif fmt == "bcrypt":
            from passlib.hash import bcrypt as bc
            return bc.verify(password, full_hash)
    except ImportError:
        pass

    return False


# ─────────────────────────────────────────────
# Hash record
# ─────────────────────────────────────────────

class HashRecord:
    """A single hash to crack with all associated metadata."""

    def __init__(self, hash_str: str, username: str = None,
                 source_file: str = None, fmt: str = None):
        self.hash_str    = hash_str.strip()
        self.username    = username
        self.source_file = source_file
        self.fmt         = fmt or identify_hash(self.hash_str)
        self.plaintext   = None       # filled when cracked
        self.cracked_by  = None       # "dictionary" | "mutation" | "bruteforce"
        self.attempts    = 0

    def is_cracked(self) -> bool:
        return self.plaintext is not None

    def is_crackable(self) -> bool:
        """Return False for formats that need deps we may not have."""
        return self.fmt != "unknown"

    def verify(self, candidate: str) -> bool:
        """Check if candidate matches this hash."""
        self.attempts += 1
        if self.fmt in ("sha512crypt", "md5crypt", "sha256crypt", "bcrypt"):
            return verify_crypt_hash(candidate, self.hash_str)
        computed = compute_hash(candidate, self.fmt)
        return computed is not None and computed.lower() == self.hash_str.lower()

    def to_dict(self) -> dict:
        return {
            "hash":       self.hash_str,
            "username":   self.username,
            "source":     self.source_file,
            "format":     self.fmt,
            "cracked":    self.is_cracked(),
            "plaintext":  self.plaintext,
            "cracked_by": self.cracked_by,
            "attempts":   self.attempts,
        }

    def __repr__(self):
        tag = f"[{self.username}]" if self.username else ""
        cracked = f" → {self.plaintext}" if self.plaintext else " (uncracked)"
        return f"HashRecord{tag}({self.fmt}:{self.hash_str[:16]}...{cracked})"


# ─────────────────────────────────────────────
# Loaders
# ─────────────────────────────────────────────

def load_hash_file(path: str) -> list[HashRecord]:
    """
    Load hashes from a file. Supports:
    - Plain hash per line
    - user:hash format
    - /etc/shadow format (user:$X$salt$hash:...)
    - hashcat format (hash:plaintext already cracked — skip)
    """
    records = []
    source  = os.path.basename(path)

    try:
        with open(path, "r", errors="ignore") as f:
            lines = f.readlines()
    except Exception as e:
        print(f"  [ERROR] Cannot read {path}: {e}")
        return records

    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # Shadow format: username:$X$salt$hash:lastchange:...
        if ":" in line:
            parts = line.split(":")
            username = parts[0]
            hash_str = parts[1] if len(parts) > 1 else ""

            # Skip locked/no-password accounts
            if hash_str in ("!", "!!", "*", "x", ""):
                continue

            fmt = identify_hash(hash_str)
            if fmt != "unknown":
                records.append(HashRecord(hash_str, username=username,
                                          source_file=source, fmt=fmt))
        else:
            # Plain hash
            fmt = identify_hash(line)
            if fmt != "unknown":
                records.append(HashRecord(line, source_file=source, fmt=fmt))

    return records


def load_from_loot_json(loot_json_path: str) -> list[HashRecord]:
    """
    Parse a privesc-checker loot JSON output and extract hash sources.
    Looks for:
    - /etc/shadow paths in findings
    - Credential files containing hashes
    - Any path ending in shadow, passwd, .htpasswd
    """
    records = []

    try:
        with open(loot_json_path, "r") as f:
            data = json.load(f)
    except Exception as e:
        print(f"  [ERROR] Cannot parse loot JSON: {e}")
        return records

    # Navigate: data["results"]["loot"]["findings"]
    results  = data.get("results", data)  # support both wrapped and bare results
    loot     = results.get("loot", {})
    findings = loot.get("findings", [])

    shadow_keywords = ("shadow", "passwd", ".htpasswd", "password", "hash")
    found_paths = set()

    for finding in findings:
        path = finding.get("path", "")
        if not path:
            continue

        # Direct shadow/passwd file hits
        if any(kw in path.lower() for kw in shadow_keywords):
            if os.path.exists(path) and path not in found_paths:
                found_paths.add(path)
                loaded = load_hash_file(path)
                records.extend(loaded)
                if loaded:
                    print(f"  [LOOT] Loaded {len(loaded)} hashes from {path}")

        # Credential files that might contain hashes
        cred_hits = finding.get("credential_hits", [])
        for hit in cred_hits:
            if "hash" in hit.get("pattern", "").lower():
                if os.path.exists(path) and path not in found_paths:
                    found_paths.add(path)
                    loaded = load_hash_file(path)
                    records.extend(loaded)

    # Also check world-writable findings that might include shadow
    for check_key in ("world_writable",):
        check_data = results.get(check_key, {})
        for finding in check_data.get("findings", []):
            path = finding.get("path", "")
            if "shadow" in path.lower() and os.path.exists(path):
                if path not in found_paths:
                    found_paths.add(path)
                    loaded = load_hash_file(path)
                    records.extend(loaded)
                    if loaded:
                        print(f"  [LOOT] Loaded {len(loaded)} hashes from {path} (world-writable finding)")

    if not records:
        print("  [LOOT] No crackable hashes found in loot JSON")
        print("         Tip: run privesc-checker with --checks loot world_writable --output json first")

    return records


def load_inline_hashes(hash_strings: list[str]) -> list[HashRecord]:
    """Load hashes passed directly on the command line."""
    records = []
    for h in hash_strings:
        fmt = identify_hash(h.strip())
        if fmt != "unknown":
            records.append(HashRecord(h.strip(), source_file="cli"))
        else:
            print(f"  [WARN] Could not identify hash format: {h[:32]}...")
    return records
