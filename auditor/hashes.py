"""
hashes.py - Hash identification, parsing, loading, and crypt dependency checking.
"""

import hashlib
import re
import os
import json
from pathlib import Path


# ─────────────────────────────────────────────
# Dependency check
# ─────────────────────────────────────────────

def check_crypt_support() -> dict:
    """
    Check what crypt backends are available.
    Returns dict: { "crypt": bool, "passlib": bool, "crypt_formats": [str] }
    Called at startup when shadow-format hashes are detected.
    """
    result = {"crypt": False, "passlib": False, "crypt_formats": []}

    try:
        import crypt  # noqa — stdlib, removed in 3.13
        result["crypt"] = True
        result["crypt_formats"] = ["sha512crypt", "sha256crypt", "md5crypt", "bcrypt"]
    except ImportError:
        pass

    if not result["crypt"]:
        try:
            import passlib.hash  # noqa
            result["passlib"] = True
            result["crypt_formats"] = ["sha512crypt", "sha256crypt", "md5crypt", "bcrypt"]
        except ImportError:
            pass

    return result


def warn_crypt_missing(formats_needed: list) -> None:
    """Print a clear warning if crypt hashes are found but no backend available."""
    support = check_crypt_support()
    shadow_formats = [f for f in formats_needed
                      if f in ("sha512crypt", "sha256crypt", "md5crypt", "bcrypt")]
    if shadow_formats and not support["crypt"] and not support["passlib"]:
        print(
            f"\n  [WARN] Shadow-format hashes detected ({', '.join(set(shadow_formats))}) "
            "but no crypt backend found.\n"
            "  Python's `crypt` module was removed in 3.13. Install passlib to crack these:\n"
            "    pip install passlib bcrypt\n"
        )


# ─────────────────────────────────────────────
# Hash format definitions
# ─────────────────────────────────────────────

HASH_FORMATS = {
    "md5":        {"length": 32,  "label": "MD5"},
    "sha1":       {"length": 40,  "label": "SHA1"},
    "sha256":     {"length": 64,  "label": "SHA256"},
    "sha512":     {"length": 128, "label": "SHA512"},
    "sha512crypt":{"length": None,"label": "SHA512-crypt ($6$)"},
    "md5crypt":   {"length": None,"label": "MD5-crypt ($1$)"},
    "bcrypt":     {"length": None,"label": "bcrypt ($2*$)"},
    "sha256crypt":{"length": None,"label": "SHA256-crypt ($5$)"},
    "ntlm":       {"length": 32,  "label": "NTLM"},
}

SHADOW_PREFIXES = {
    "$1$":  "md5crypt",
    "$2a$": "bcrypt",
    "$2b$": "bcrypt",
    "$2y$": "bcrypt",
    "$5$":  "sha256crypt",
    "$6$":  "sha512crypt",
}


# ─────────────────────────────────────────────
# Identification
# ─────────────────────────────────────────────

def identify_hash(hash_str: str) -> str:
    """Identify hash type. Returns format key or 'unknown'."""
    h = hash_str.strip()

    for prefix, fmt in SHADOW_PREFIXES.items():
        if h.startswith(prefix):
            return fmt

    if re.match(r"^[a-f0-9]+$", h, re.IGNORECASE):
        length = len(h)
        if length == 32:  return "md5"
        elif length == 40: return "sha1"
        elif length == 64: return "sha256"
        elif length == 128: return "sha512"

    return "unknown"


# ─────────────────────────────────────────────
# Computation
# ─────────────────────────────────────────────

def compute_hash(password: str, fmt: str, salt: str = None) -> str | None:
    """Compute hash of password in given format."""
    if fmt == "md5":
        return hashlib.md5(password.encode()).hexdigest()
    elif fmt == "sha1":
        return hashlib.sha1(password.encode()).hexdigest()
    elif fmt == "sha256":
        return hashlib.sha256(password.encode()).hexdigest()
    elif fmt == "sha512":
        return hashlib.sha512(password.encode()).hexdigest()
    elif fmt == "ntlm":
        # no re-import — hashlib already imported at module level
        return hashlib.new("md4", password.encode("utf-16le")).hexdigest()
    elif fmt in ("sha512crypt", "md5crypt", "sha256crypt", "bcrypt"):
        return _compute_crypt_hash(password, fmt, salt)
    return None


def _compute_crypt_hash(password: str, fmt: str, full_hash: str) -> str | None:
    """Compute shadow-style crypt hash. full_hash provides the salt spec."""
    try:
        import crypt
        return crypt.crypt(password, full_hash)
    except ImportError:
        pass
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
    return None


def verify_crypt_hash(password: str, full_hash: str) -> bool:
    """Verify password against full shadow-style hash (salt embedded)."""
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
# HashRecord
# ─────────────────────────────────────────────

class HashRecord:
    """A single hash entry with all associated metadata."""

    def __init__(self, hash_str: str, username: str = None,
                 source_file: str = None, fmt: str = None):
        self.hash_str    = hash_str.strip()
        self.username    = username
        self.source_file = source_file
        self.fmt         = fmt or identify_hash(self.hash_str)
        self.plaintext   = None
        self.cracked_by  = None
        self.attempts    = 0

    def is_cracked(self) -> bool:
        return self.plaintext is not None

    def is_crackable(self) -> bool:
        return self.fmt != "unknown"

    def verify(self, candidate: str) -> bool:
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
        tag     = f"[{self.username}]" if self.username else ""
        cracked = f" → {self.plaintext}" if self.plaintext else " (uncracked)"
        return f"HashRecord{tag}({self.fmt}:{self.hash_str[:16]}...{cracked})"


# ─────────────────────────────────────────────
# Loaders
# ─────────────────────────────────────────────

def load_hash_file(path: str) -> list:
    """
    Load hashes from file. Supports:
    - Plain hash per line
    - user:hash format
    - /etc/shadow format (user:$X$salt$hash:...)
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

        if ":" in line:
            parts    = line.split(":")
            username = parts[0]
            hash_str = parts[1] if len(parts) > 1 else ""
            if hash_str in ("!", "!!", "*", "x", ""):
                continue
            fmt = identify_hash(hash_str)
            if fmt != "unknown":
                records.append(HashRecord(hash_str, username=username,
                                          source_file=source, fmt=fmt))
        else:
            fmt = identify_hash(line)
            if fmt != "unknown":
                records.append(HashRecord(line, source_file=source, fmt=fmt))

    return records


def load_from_loot_json(loot_json_path: str) -> tuple:
    """
    Parse privesc-checker loot JSON and extract:
    - records: any hashes loadable from paths accessible on THIS machine
    - suggested_paths: paths found in loot that should be exfiltrated from target

    Returns (records: list[HashRecord], suggested_paths: list[str])

    Note: --from-loot works correctly only when run ON the target machine.
    When run on the attacker machine, use the suggested_paths to know what
    to exfiltrate, then pass those files via --hashfile.
    """
    records         = []
    suggested_paths = []

    try:
        with open(loot_json_path, "r") as f:
            data = json.load(f)
    except Exception as e:
        print(f"  [ERROR] Cannot parse loot JSON: {e}")
        return records, suggested_paths

    results  = data.get("results", data)
    loot     = results.get("loot", {})
    findings = loot.get("findings", [])

    shadow_keywords  = ("shadow", "passwd", ".htpasswd")
    found_paths      = set()

    for finding in findings:
        path = finding.get("path", "")
        if not path:
            continue

        is_shadow = any(kw in path.lower() for kw in shadow_keywords)
        is_cred   = finding.get("category") == "credentials"

        if is_shadow or is_cred:
            suggested_paths.append(path)
            # Only try to load if path actually exists on this machine
            if os.path.exists(path) and path not in found_paths:
                found_paths.add(path)
                loaded = load_hash_file(path)
                if loaded:
                    records.extend(loaded)
                    print(f"  [LOOT] Loaded {len(loaded)} hashes from {path}")

    # Also check world_writable findings for shadow files
    for check_key in ("world_writable",):
        check_data = results.get(check_key, {})
        for finding in check_data.get("findings", []):
            path = finding.get("path", "")
            if "shadow" in path.lower():
                if path not in suggested_paths:
                    suggested_paths.append(path)
                if os.path.exists(path) and path not in found_paths:
                    found_paths.add(path)
                    loaded = load_hash_file(path)
                    if loaded:
                        records.extend(loaded)

    return records, suggested_paths


def load_inline_hashes(hash_strings: list) -> list:
    """Load hashes passed directly on the command line."""
    records = []
    for h in hash_strings:
        fmt = identify_hash(h.strip())
        if fmt != "unknown":
            records.append(HashRecord(h.strip(), source_file="cli"))
        else:
            print(f"  [WARN] Could not identify hash format: {h[:32]}...")
    return records


# ─────────────────────────────────────────────
# Wordlist utilities
# ─────────────────────────────────────────────

def wordlist_line_count(path: str) -> int:
    """Count lines in wordlist efficiently without reading into memory."""
    try:
        count = 0
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                count += chunk.count(b"\n")
        return count
    except Exception:
        return 0
