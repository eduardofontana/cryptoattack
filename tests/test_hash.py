"""Tests for CRYPTOATTACK core behavior."""

from pathlib import Path

from cryptoattack.core.brute import brute_force_attack
from cryptoattack.core.dictionary import dictionary_attack
from cryptoattack.core.hash_utils import detect_hash_type, generate_hash
from cryptoattack.core.rainbow import build_rainbow_table, lookup_rainbow_table
from cryptoattack.core.stats import AttackStats


def test_hash_generation() -> None:
    assert generate_hash("abc", "md5") == "900150983cd24fb0d6963f7d28e17f72"
    assert generate_hash("abc", "sha1") == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert generate_hash("abc", "sha256") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hash_detection() -> None:
    assert detect_hash_type(generate_hash("abc", "md5")) == "md5"
    assert detect_hash_type(generate_hash("abc", "sha1")) == "sha1"
    assert detect_hash_type(generate_hash("abc", "sha256")) == "sha256"
    assert detect_hash_type("not-a-hash") is None


def test_dictionary_attack_success_and_failure(tmp_path: Path) -> None:
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("alpha\nsecret\nomega\n", encoding="utf-8")

    found = dictionary_attack(generate_hash("secret", "sha256"), "sha256", wordlist, 2, AttackStats(total_candidates=3))
    missing = dictionary_attack(generate_hash("absent", "sha256"), "sha256", wordlist, 2, AttackStats(total_candidates=3))

    assert found.found is True
    assert found.password == "secret"
    assert missing.found is False


def test_bruteforce_attack_success_and_failure() -> None:
    found = brute_force_attack(
        target_hash=generate_hash("12", "md5"),
        algorithm="md5",
        charset="012",
        min_length=1,
        max_length=2,
        threads=2,
        stats=AttackStats(total_candidates=12),
        batch_size=2,
    )
    missing = brute_force_attack(
        target_hash=generate_hash("99", "md5"),
        algorithm="md5",
        charset="012",
        min_length=1,
        max_length=2,
        threads=2,
        stats=AttackStats(total_candidates=12),
        batch_size=2,
    )

    assert found.found is True
    assert found.password == "12"
    assert missing.found is False


def test_rainbow_table_lookup(tmp_path: Path) -> None:
    wordlist = tmp_path / "words.txt"
    table = tmp_path / "rainbow.json"
    wordlist.write_text("alpha\nsecret\n", encoding="utf-8")

    count = build_rainbow_table(wordlist, "sha1", table)
    result = lookup_rainbow_table(generate_hash("secret", "sha1"), table, AttackStats(total_candidates=1))

    assert count == 2
    assert result == "secret"


def test_small_attack_performance_constraint() -> None:
    stats = AttackStats(total_candidates=100)
    result = brute_force_attack(
        target_hash=generate_hash("9", "sha256"),
        algorithm="sha256",
        charset="0123456789",
        min_length=1,
        max_length=1,
        threads=2,
        stats=stats,
        batch_size=3,
    )
    assert result.found is True
    assert result.elapsed < 2.0
