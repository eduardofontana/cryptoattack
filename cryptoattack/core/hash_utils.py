"""Hash generation and detection helpers."""

from __future__ import annotations

import hashlib
import re

from cryptoattack.config.settings import SUPPORTED_ALGORITHMS


HASH_LENGTHS: dict[int, str] = {
    32: "md5",
    40: "sha1",
    64: "sha256",
}


def normalize_algorithm(algorithm: str) -> str:
    """Return a canonical hashlib algorithm name or raise ValueError."""
    normalized = algorithm.lower().strip()
    if normalized not in SUPPORTED_ALGORITHMS:
        supported = ", ".join(SUPPORTED_ALGORITHMS)
        raise ValueError(f"Unsupported hash algorithm '{algorithm}'. Use: {supported}.")
    return normalized


def generate_hash(plaintext: str, algorithm: str) -> str:
    """Generate a hexadecimal digest for plaintext using a supported algorithm."""
    normalized = normalize_algorithm(algorithm)
    hasher = hashlib.new(normalized)
    hasher.update(plaintext.encode("utf-8"))
    return hasher.hexdigest()


def detect_hash_type(digest: str) -> str | None:
    """Detect a common hash type from length and hexadecimal format.

    This is a heuristic only. Different algorithms can share output sizes in
    broader contexts, but MD5/SHA1/SHA256 are distinguishable by hex length.
    """
    clean = digest.strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", clean):
        return None
    return HASH_LENGTHS.get(len(clean))


def verify_candidate(candidate: str, target_hash: str, algorithm: str) -> bool:
    """Return True when candidate hashes to target_hash."""
    return generate_hash(candidate, algorithm) == target_hash.lower().strip()
