"""Argument parser and CLI entrypoint for CRYPTOATTACK."""

from __future__ import annotations

import argparse
import sys

from rich.console import Console

from cryptoattack import __version__
from cryptoattack.cli.commands import (
    handle_brute,
    handle_detect,
    handle_dictionary,
    handle_hash,
    handle_rainbow_build,
    handle_rainbow_lookup,
)
from cryptoattack.config.settings import DEFAULT_BATCH_SIZE, DEFAULT_THREADS

console = Console()


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="cryptoattack",
        description="Hacker-style cryptographic attack simulator for ethical education.",
    )
    parser.add_argument("--version", action="version", version=f"CRYPTOATTACK {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    hash_parser = subparsers.add_parser("hash", help="Generate a hash for plaintext.")
    hash_parser.add_argument("text", help="Plaintext to hash.")
    hash_parser.add_argument("-a", "--algorithm", default="sha256", choices=("md5", "sha1", "sha256"))
    hash_parser.set_defaults(func=handle_hash)

    detect_parser = subparsers.add_parser("detect", help="Auto-detect hash type.")
    detect_parser.add_argument("hash", help="Target hash.")
    detect_parser.set_defaults(func=handle_detect)

    brute_parser = subparsers.add_parser("brute", help="Run brute force attack simulation.")
    brute_parser.add_argument("hash", help="Target hash.")
    brute_parser.add_argument("-a", "--algorithm", choices=("md5", "sha1", "sha256"), help="Hash algorithm. Auto-detected when omitted.")
    brute_parser.add_argument("--min-length", type=int, default=1)
    brute_parser.add_argument("--max-length", type=int, default=4)
    brute_parser.add_argument("--charset", choices=("numeric", "alpha", "alphanumeric"), default="numeric")
    brute_parser.add_argument("--custom-charset", help="Override --charset with explicit characters.")
    brute_parser.add_argument("-t", "--threads", type=int, default=DEFAULT_THREADS)
    brute_parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    brute_parser.set_defaults(func=handle_brute)

    dict_parser = subparsers.add_parser("dict", help="Run dictionary attack simulation.")
    dict_parser.add_argument("hash", help="Target hash.")
    dict_parser.add_argument("-w", "--wordlist", required=True, help="Path to wordlist.")
    dict_parser.add_argument("-a", "--algorithm", choices=("md5", "sha1", "sha256"), help="Hash algorithm. Auto-detected when omitted.")
    dict_parser.add_argument("-t", "--threads", type=int, default=DEFAULT_THREADS)
    dict_parser.set_defaults(func=handle_dictionary)

    rainbow_parser = subparsers.add_parser("rainbow", help="Build or query simplified rainbow tables.")
    rainbow_subparsers = rainbow_parser.add_subparsers(dest="rainbow_command", required=True)

    build_parser_ = rainbow_subparsers.add_parser("build", help="Build a precomputed hash table.")
    build_parser_.add_argument("-w", "--wordlist", required=True, help="Path to wordlist.")
    build_parser_.add_argument("-a", "--algorithm", default="sha256", choices=("md5", "sha1", "sha256"))
    build_parser_.add_argument("-o", "--output", required=True, help="Output JSON table path.")
    build_parser_.set_defaults(func=handle_rainbow_build)

    lookup_parser = rainbow_subparsers.add_parser("lookup", help="Lookup hash in a precomputed table.")
    lookup_parser.add_argument("hash", help="Target hash.")
    lookup_parser.add_argument("-T", "--table", required=True, help="Rainbow table JSON path.")
    lookup_parser.set_defaults(func=handle_rainbow_lookup)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CRYPTOATTACK CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user.[/yellow]")
        return 130
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
