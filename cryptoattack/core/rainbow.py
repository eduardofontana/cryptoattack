"""Simplified rainbow table implementation."""

from __future__ import annotations

import json
from pathlib import Path

from cryptoattack.core.hash_utils import generate_hash
from cryptoattack.core.stats import AttackStats


def build_rainbow_table(wordlist_path: str | Path, algorithm: str, output_path: str | Path) -> int:
    """Precompute a hash-to-password lookup table from a wordlist."""
    source = Path(wordlist_path)
    destination = Path(output_path)
    if not source.exists():
        raise FileNotFoundError(f"Wordlist not found: {source}")

    table: dict[str, str] = {}
    for line in source.read_text(encoding="utf-8", errors="ignore").splitlines():
        password = line.strip()
        if password:
            table[generate_hash(password, algorithm)] = password

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(table, indent=2, sort_keys=True), encoding="utf-8")
    return len(table)


def lookup_rainbow_table(target_hash: str, table_path: str | Path, stats: AttackStats) -> str | None:
    """Look up a hash in a precomputed JSON rainbow table."""
    path = Path(table_path)
    if not path.exists():
        raise FileNotFoundError(f"Rainbow table not found: {path}")

    table = json.loads(path.read_text(encoding="utf-8"))
    stats.increment()
    value = table.get(target_hash.lower().strip())
    return value if isinstance(value, str) else None
