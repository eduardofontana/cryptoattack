"""Dictionary attack simulation engine."""

from __future__ import annotations

import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

from cryptoattack.core.brute import AttackResult
from cryptoattack.core.hash_utils import verify_candidate
from cryptoattack.core.stats import AttackStats


def load_wordlist(path: str | Path) -> list[str]:
    """Load a newline-delimited wordlist from disk."""
    wordlist_path = Path(path)
    if not wordlist_path.exists():
        raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")
    return [
        line.strip()
        for line in wordlist_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip()
    ]


def _scan_words(
    words: list[str],
    target_hash: str,
    algorithm: str,
    stats: AttackStats,
    stop_event: threading.Event,
) -> str | None:
    for word in words:
        if stop_event.is_set():
            return None
        stats.increment()
        if verify_candidate(word, target_hash, algorithm):
            stop_event.set()
            return word
    return None


def _chunks(items: list[str], count: int) -> list[list[str]]:
    count = max(1, count)
    chunk_size = max(1, (len(items) + count - 1) // count)
    return [items[index : index + chunk_size] for index in range(0, len(items), chunk_size)]


def dictionary_attack(
    target_hash: str,
    algorithm: str,
    wordlist_path: str | Path,
    threads: int,
    stats: AttackStats,
) -> AttackResult:
    """Run a multithreaded dictionary attack simulation."""
    words = load_wordlist(wordlist_path)
    stop_event = threading.Event()
    found_password: str | None = None

    with ThreadPoolExecutor(max_workers=max(1, threads)) as executor:
        futures = {
            executor.submit(_scan_words, chunk, target_hash, algorithm, stats, stop_event)
            for chunk in _chunks(words, threads)
        }
        while futures and found_password is None:
            done, futures = wait(futures, return_when=FIRST_COMPLETED)
            for future in done:
                result = future.result()
                if result is not None:
                    found_password = result
                    stop_event.set()
                    break

    return AttackResult(
        found=found_password is not None,
        password=found_password,
        attempts=stats.attempts,
        elapsed=stats.elapsed,
    )
