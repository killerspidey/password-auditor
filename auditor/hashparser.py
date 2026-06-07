"""
hashparser.py - Detect hash types, parse hash files and /etc/shadow format
"""

import re
import hashlib
from pathlib import Path


# Hash format signatures
HASH_FORMATS = {
    "md5":        re.compile(r'^[a-fA-F0-9]{32}$'),
    "sha1":       re.compile(r'^[a-fA-F0-9]{40}$'),
    "sha256":     re.compile(r'^[a-fA-F0-9]{64}$'),
    "sha512":     re.compile(r'^[a-fA-F0-9]{128}$'),
    "md5crypt":   re.compile(r'^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$'),
    "sha512crypt": re.compile(r'^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$'),
    "sha256crypt": re.compile(r'^\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$'),
    "bcrypt":     re.compile(r'^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$'),
    "ntlm":       re.compile(r'^[a-fA-F0-9]{32}$'),  # same length as md5 — distinguished by context
}

# Supported for cracking in this tool
CRACKABLE = {"md5", "sha1", "sha256", "sha512", "md5crypt", "sha256crypt", "sha512crypt"}

# Not supported — flag clearly
UNSUPPORTED = {"bcrypt", "ntlm"}


def detect_hash_type(hash_str: str) -> str:
    """
    Detect hash type from format.
    Returns type string or 'unknown'.
    """
    h = hash_str.strip()

    # Modular crypt format — most specific, check first
    if h.startswith("$6$"):
        return "sha512crypt"
    if h.startswith("$5$"):
        return "sha256crypt"
    if h.startswith("$1$"):
        return "md5crypt"
    if h.startswith("$2"):
        return "bcrypt"

    # Raw hex hashes — distinguish by length
    if re.match(r'^[a-fA-F0-9]+$', h):
        length = len(h)
        if length == 32:
            return "md5"
        if length == 40:
            return "sha1"
        if length == 64:
            return "sha256"
        if length == 128:
            return "sha512"

    return "unknown"


def hash_password(password: str, hash_type: str, salt: str = "") -> str:
    """
    Hash a password with the given algorithm.
    Returns hex digest or modular crypt string.
    """
    pwd_bytes = password.encode("utf-8", errors="replace")

    if hash_type == "md5":
        return hashlib.md5(pwd_bytes).hexdigest()

    if hash_type == "sha1":
        return hashlib.sha1(pwd_bytes).hexdigest()

    if hash_type == "sha256":
        return hashlib.sha256(pwd_bytes).hexdigest()

    if hash_type == "sha512":
        return hashlib.sha512(pwd_bytes).hexdigest()

    if hash_type in ("md5crypt", "sha256crypt", "sha512crypt"):
        return _crypt_hash(password, hash_type, salt)

    return ""


def _crypt_hash(password: str, hash_type: str, full_hash: str) -> str:
    """
    Use the system crypt() for modular crypt formats.
    full_hash is the complete hash string (used to extract salt).
    """
    try:
        import crypt
        return crypt.crypt(password, full_hash)
    except ImportError:
        # Python 3.13+ removed crypt — fall back to passlib if available
        try:
            if hash_type == "md5crypt":
                from passlib.hash import md5_crypt
                parts = full_hash.split("$")
                salt = parts[2] if len(parts) > 2 else ""
                return md5_crypt.using(salt=salt).hash(password)
            elif hash_type == "sha512crypt":
                from passlib.hash import sha512_crypt
                parts = full_hash.split("$")
                salt = parts[2] if len(parts) > 2 else ""
                return sha512_crypt.using(salt=salt).hash(password)
            elif hash_type == "sha256crypt":
                from passlib.hash import sha256_crypt
                parts = full_hash.split("$")
                salt = parts[2] if len(parts) > 2 else ""
                return sha256_crypt.using(salt=salt).hash(password)
        except ImportError:
            return "__crypt_unavailable__"
    return "__crypt_unavailable__"


def verify_hash(password: str, hash_str: str, hash_type: str) -> bool:
    """
    Verify a password against a hash.
    For crypt-based hashes, uses constant-time comparison via crypt().
    """
    hash_str = hash_str.strip()

    if hash_type in ("md5crypt", "sha256crypt", "sha512crypt"):
        result = _crypt_hash(password, hash_type, hash_str)
        return result == hash_str

    computed = hash_password(password, hash_type)
    return computed.lower() == hash_str.lower()


# ─────────────────────────────────────────────
# Hash file parsers
# ─────────────────────────────────────────────

def parse_hash_file(filepath: str) -> list[dict]:
    """
    Parse a hash file. Supports:
    - One hash per line
    - username:hash format
    - /etc/shadow format (username:$type$salt$hash:...)
    Returns list of dicts: {username, hash, hash_type, source_line, supported}
    """
    entries = []
    path = Path(filepath)

    if not path.exists():
        raise FileNotFoundError(f"Hash file not found: {filepath}")

    with open(path, "r", errors="ignore") as f:
        lines = f.readlines()

    for lineno, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        entry = _parse_line(line, lineno)
        if entry:
            entries.append(entry)

    return entries


def _parse_line(line: str, lineno: int) -> dict | None:
    """Parse a single line into a hash entry."""

    # /etc/shadow format: username:hash:last_change:min:max:warn:inactive:expire:reserved
    # Hash field can be !, *, x (locked/no password) or actual hash
    shadow_parts = line.split(":")
    if len(shadow_parts) >= 2:
        username = shadow_parts[0]
        hash_field = shadow_parts[1]

        # Skip locked/disabled accounts
        if hash_field in ("!", "*", "x", "", "!!"):
            return None

        # Looks like shadow format if hash_field starts with $ or is hex
        if hash_field.startswith("$") or re.match(r'^[a-fA-F0-9]{32,}$', hash_field):
            hash_type = detect_hash_type(hash_field)
            return {
                "username":    username,
                "hash":        hash_field,
                "hash_type":   hash_type,
                "source_line": lineno,
                "format":      "shadow" if len(shadow_parts) >= 6 else "user:hash",
                "supported":   hash_type in CRACKABLE,
                "cracked":     False,
                "plaintext":   None,
            }

    # Plain hash — no username
    hash_type = detect_hash_type(line)
    if hash_type != "unknown":
        return {
            "username":    f"hash_{lineno}",
            "hash":        line,
            "hash_type":   hash_type,
            "source_line": lineno,
            "format":      "plain",
            "supported":   hash_type in CRACKABLE,
            "cracked":     False,
            "plaintext":   None,
        }

    return None


def parse_loot_json(loot_json_path: str) -> list[str]:
    """
    Read a privesc-checker loot JSON output and extract paths to
    credential/hash files that are worth feeding into the auditor.
    Returns list of file paths.
    """
    import json
    path = Path(loot_json_path)
    if not path.exists():
        raise FileNotFoundError(f"Loot JSON not found: {loot_json_path}")

    with open(path, "r") as f:
        data = json.load(f)

    hash_paths = []

    # Navigate results -> loot -> findings
    results = data.get("results", {})
    loot_result = results.get("loot", {})
    findings = loot_result.get("findings", [])

    for finding in findings:
        fpath = finding.get("path", "")
        category = finding.get("category", "")
        ftype = finding.get("type", "")

        # We want: shadow files, hash files, readable credential files
        if not fpath:
            continue

        fname = Path(fpath).name.lower()

        # High-value shadow/passwd files
        if fname in ("shadow", "shadow-", "passwd"):
            hash_paths.append(fpath)
            continue

        # Credential hits that may contain hashes
        cred_hits = finding.get("credential_hits", [])
        if cred_hits and category == "credentials" and ftype in ("critical", "warning"):
            # Only add if file likely contains hashes, not just passwords
            if any(fname.endswith(ext) for ext in (".txt", ".lst", ".hash", ".hashes")):
                hash_paths.append(fpath)

    # Also check if loot found /etc/shadow as world-readable (critical finding)
    for finding in findings:
        issue = finding.get("issue", "").lower()
        fpath = finding.get("path", "")
        if "shadow" in issue and fpath and fpath not in hash_paths:
            hash_paths.append(fpath)

    return list(dict.fromkeys(hash_paths))  # deduplicate, preserve order
