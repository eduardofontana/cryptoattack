"""Rich-powered CLI command handlers."""

from __future__ import annotations

import argparse
import threading
import time
from pathlib import Path

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TaskID, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from cryptoattack.config.settings import (
    ALPHA_CHARSET,
    ALPHANUMERIC_CHARSET,
    DEFAULT_BATCH_SIZE,
    DEFAULT_THREADS,
    NUMERIC_CHARSET,
)
from cryptoattack.core.brute import AttackResult, brute_force_attack, count_bruteforce_candidates
from cryptoattack.core.dictionary import dictionary_attack, load_wordlist
from cryptoattack.core.hash_utils import detect_hash_type, generate_hash, normalize_algorithm
from cryptoattack.core.rainbow import build_rainbow_table, lookup_rainbow_table
from cryptoattack.core.stats import AttackStats, format_seconds

console = Console()


def print_banner() -> None:
    """Render the CRYPTOATTACK banner."""
    banner = Text(
        r"""
   ______ ____   __  __ ____  ______ ____   ___    ______ ______ ___    ______ __ __
  / ____// __ \ / / / // __ \/_  __// __ \ /   |  /_  __//_  __//   |  / ____// //_/
 / /    / /_/ // /_/ // /_/ / / /  / / / // /| |   / /    / /  / /| | / /    / ,<   
/ /___ / _, _// __  // ____/ / /  / /_/ // ___ |  / /    / /  / ___ |/ /___ / /| |  
\____//_/ |_|/_/ /_//_/     /_/   \____//_/  |_| /_/    /_/  /_/  |_|\____//_/ |_|  
""",
        style="bold green",
    )
    console.print(banner)
    console.print('[cyan]"Break the hash. Understand the system."[/cyan]\n')


def educational_panel(attack: str) -> Panel:
    """Return an educational explanation panel for an attack."""
    content = {
        "brute": (
            "[cyan][INFO][/cyan] Running brute force attack by generating every possible candidate.\n"
            "[yellow][WHY][/yellow] It works when the search space is small enough to exhaust.\n"
            "[red][RISK][/red] Short passwords and limited character diversity are cracked quickly."
        ),
        "dict": (
            "[cyan][INFO][/cyan] Running dictionary attack using a supplied wordlist.\n"
            "[yellow][WHY][/yellow] Many users reuse common or predictable passwords.\n"
            "[red][RISK][/red] Weak password policy allows fast compromise from known lists."
        ),
        "rainbow": (
            "[cyan][INFO][/cyan] Using a precomputed hash-to-password lookup table.\n"
            "[yellow][WHY][/yellow] Precomputation moves the expensive hashing work before the attack.\n"
            "[red][RISK][/red] Unsalted hashes are vulnerable because identical passwords share hashes."
        ),
    }[attack]
    return Panel(content, title="Educational Mode", border_style="cyan")


def resolve_algorithm(target_hash: str, algorithm: str | None) -> str:
    """Use explicit algorithm or auto-detect from the target hash."""
    if algorithm:
        return normalize_algorithm(algorithm)
    detected = detect_hash_type(target_hash)
    if detected is None:
        raise ValueError("Could not auto-detect hash type. Provide --algorithm.")
    return detected


def resolve_charset(charset_name: str, custom_charset: str | None) -> str:
    """Resolve a named or custom brute force charset."""
    if custom_charset:
        return custom_charset
    if charset_name == "numeric":
        return NUMERIC_CHARSET
    if charset_name == "alpha":
        return ALPHA_CHARSET
    return ALPHANUMERIC_CHARSET


def make_progress(total: int | None) -> tuple[Progress, TaskID]:
    """Create a rich progress display."""
    progress = Progress(
        TextColumn("[green]>[/green]"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=None),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
    )
    task = progress.add_task("Attacking", total=total)
    return progress, task


def run_with_live_stats(
    stats: AttackStats,
    progress: Progress,
    task: TaskID,
    worker: threading.Thread,
) -> None:
    """Refresh progress and statistics while an attack thread is running."""
    with Live(progress, console=console, refresh_per_second=8):
        while worker.is_alive():
            progress.update(task, completed=stats.attempts)
            time.sleep(0.12)
        progress.update(task, completed=stats.attempts)


def print_stats(stats: AttackStats) -> None:
    """Render runtime statistics."""
    table = Table(title="Stats", border_style="cyan")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Attempts", f"{stats.attempts:,}")
    table.add_row("Hashes/sec", f"{stats.hashes_per_second:,.2f}")
    table.add_row("Elapsed", format_seconds(stats.elapsed))
    table.add_row("ETA", format_seconds(stats.estimated_remaining_seconds))
    console.print(table)


def print_result(result: AttackResult) -> None:
    """Render attack result."""
    if result.found:
        console.print(Panel(f"[green]Password found:[/green] [bold]{result.password}[/bold]", title="Results", border_style="green"))
    else:
        console.print(Panel("[red]Password not found in the tested search space.[/red]", title="Results", border_style="red"))


def handle_hash(args: argparse.Namespace) -> int:
    """Generate a hash from plaintext."""
    print_banner()
    algorithm = normalize_algorithm(args.algorithm)
    digest = generate_hash(args.text, algorithm)
    console.print(Panel(f"[cyan]Algorithm:[/cyan] {algorithm}\n[green]Hash:[/green] {digest}", title="Hash Generator"))
    return 0


def handle_detect(args: argparse.Namespace) -> int:
    """Detect hash type."""
    print_banner()
    detected = detect_hash_type(args.hash)
    if detected:
        console.print(f"[green]Detected:[/green] {detected}")
        return 0
    console.print("[red]Could not detect hash type.[/red]")
    return 1


def handle_brute(args: argparse.Namespace) -> int:
    """Run brute force command."""
    print_banner()
    console.print(educational_panel("brute"))
    algorithm = resolve_algorithm(args.hash, args.algorithm)
    charset = resolve_charset(args.charset, args.custom_charset)
    total = count_bruteforce_candidates(charset, args.min_length, args.max_length)
    stats = AttackStats(total_candidates=total)
    result_holder: dict[str, AttackResult] = {}

    def worker() -> None:
        result_holder["result"] = brute_force_attack(
            target_hash=args.hash,
            algorithm=algorithm,
            charset=charset,
            min_length=args.min_length,
            max_length=args.max_length,
            threads=args.threads,
            stats=stats,
            batch_size=args.batch_size,
        )

    progress, task = make_progress(total)
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    run_with_live_stats(stats, progress, task, thread)
    thread.join()
    print_result(result_holder["result"])
    print_stats(stats)
    return 0 if result_holder["result"].found else 2


def handle_dictionary(args: argparse.Namespace) -> int:
    """Run dictionary command."""
    print_banner()
    console.print(educational_panel("dict"))
    algorithm = resolve_algorithm(args.hash, args.algorithm)
    words = load_wordlist(args.wordlist)
    stats = AttackStats(total_candidates=len(words))
    result_holder: dict[str, AttackResult] = {}

    def worker() -> None:
        result_holder["result"] = dictionary_attack(args.hash, algorithm, args.wordlist, args.threads, stats)

    progress, task = make_progress(len(words))
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    run_with_live_stats(stats, progress, task, thread)
    thread.join()
    print_result(result_holder["result"])
    print_stats(stats)
    return 0 if result_holder["result"].found else 2


def handle_rainbow_build(args: argparse.Namespace) -> int:
    """Build rainbow table command."""
    print_banner()
    console.print(educational_panel("rainbow"))
    algorithm = normalize_algorithm(args.algorithm)
    count = build_rainbow_table(args.wordlist, algorithm, args.output)
    console.print(Panel(f"[green]Built {count:,} entries[/green]\n[cyan]Output:[/cyan] {Path(args.output)}", title="Rainbow Table"))
    return 0


def handle_rainbow_lookup(args: argparse.Namespace) -> int:
    """Lookup rainbow table command."""
    print_banner()
    console.print(educational_panel("rainbow"))
    stats = AttackStats(total_candidates=1)
    password = lookup_rainbow_table(args.hash, args.table, stats)
    print_result(AttackResult(password is not None, password, stats.attempts, stats.elapsed))
    print_stats(stats)
    return 0 if password else 2
