"""Brute force attack simulation engine."""

from __future__ import annotations

import itertools
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Iterable, Iterator

from cryptoattack.core.hash_utils import verify_candidate
from cryptoattack.core.stats import AttackStats


@dataclass(frozen=True)
class AttackResult:
    """Result returned by attack engines."""

    found: bool
    password: str | None
    attempts: int
    elapsed: float


def count_bruteforce_candidates(charset: str, min_length: int, max_length: int) -> int:
    """Return the total number of generated brute force candidates."""
    return sum(len(charset) ** length for length in range(min_length, max_length + 1))


def generate_candidates(charset: str, min_length: int, max_length: int) -> Iterator[str]:
    """Yield all candidate passwords in increasing length order."""
    for length in range(min_length, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


def _batched(iterator: Iterable[str], size: int) -> Iterator[list[str]]:
    batch: list[str] = []
    for item in iterator:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def _scan_batch(
    candidates: list[str],
    target_hash: str,
    algorithm: str,
    stats: AttackStats,
    stop_event: threading.Event,
) -> str | None:
    for candidate in candidates:
        if stop_event.is_set():
            return None
        stats.increment()
        if verify_candidate(candidate, target_hash, algorithm):
            stop_event.set()
            return candidate
    return None


def brute_force_attack(
    target_hash: str,
    algorithm: str,
    charset: str,
    min_length: int,
    max_length: int,
    threads: int,
    stats: AttackStats,
    batch_size: int = 1000,
) -> AttackResult:
    """Run a multithreaded brute force attack simulation."""
    if min_length < 1 or max_length < min_length:
        raise ValueError("Length bounds must satisfy 1 <= min_length <= max_length.")
    if not charset:
        raise ValueError("Charset cannot be empty.")

    stop_event = threading.Event()
    found_password: str | None = None
    candidates = _batched(generate_candidates(charset, min_length, max_length), batch_size)

    with ThreadPoolExecutor(max_workers=max(1, threads)) as executor:
        futures = set()
        for batch in candidates:
            if stop_event.is_set():
                break
            futures.add(executor.submit(_scan_batch, batch, target_hash, algorithm, stats, stop_event))
            if len(futures) >= max(1, threads) * 2:
                done, futures = wait(futures, return_when=FIRST_COMPLETED)
                for future in done:
                    result = future.result()
                    if result is not None:
                        found_password = result
                        stop_event.set()
                        break
        for future in futures:
            result = future.result()
            if result is not None and found_password is None:
                found_password = result
                stop_event.set()

    return AttackResult(
        found=found_password is not None,
        password=found_password,
        attempts=stats.attempts,
        elapsed=stats.elapsed,
    )
