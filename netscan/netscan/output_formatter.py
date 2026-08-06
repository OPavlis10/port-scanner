"""Zobrazení výsledků v terminálu a export do souboru.

Tento modul je záměrně oddělený od skeneru. Scanner neví nic o barvách ani
o tabulkách, jen volá callback ``on_result``. Kdybys chtěl místo terminálu
posílat výsledky do webového API nebo do databáze, měníš jen tady.

Používáme knihovnu ``rich``, protože umí tři věci naráz: barevný výstup,
tabulky se zarovnáním a živý progress bar, který se přepisuje na místě.
Kdyby rich nebyl k dispozici, modul se degraduje na obyčejný print - proto
je import obalený v try/except a existuje textový fallback.
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .dns_utils import TargetInfo
from .scanner import CLOSED, ERROR, FILTERED, OPEN, PortResult, ScanStats

try:
    from rich.console import Console
    from rich.progress import (BarColumn, MofNCompleteColumn, Progress,
                               SpinnerColumn, TextColumn, TimeElapsedColumn,
                               TimeRemainingColumn)
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:  # pragma: no cover
    RICH_AVAILABLE = False

# Barva podle stavu portu. Konvence: zelená = zajímavý nález, šedá = nuda,
# žlutá = nejistota, červená = problém na naší straně.
STATE_STYLE = {
    OPEN: "bold green",
    CLOSED: "dim",
    FILTERED: "yellow",
    ERROR: "bold red",
}

STATE_LABEL = {
    OPEN: "otevřený",
    CLOSED: "zavřený",
    FILTERED: "filtrovaný",
    ERROR: "chyba",
}


class Reporter:
    """Obaluje veškerý výstup do terminálu."""

    def __init__(self, quiet: bool = False, no_color: bool = False) -> None:
        self.quiet = quiet
        if RICH_AVAILABLE:
            # stderr=False -> tabulka jde na stdout, aby se dala přesměrovat.
            self.console = Console(no_color=no_color, highlight=False)
        else:
            self.console = None

    # --- jednoduché zprávy -------------------------------------------------

    def info(self, text: str) -> None:
        if self.quiet:
            return
        if self.console:
            self.console.print(text)
        else:
            print(_strip_markup(text))

    def warn(self, text: str) -> None:
        if self.console:
            self.console.print(f"[yellow]{text}[/yellow]", highlight=False)
        else:
            print(_strip_markup(text), file=sys.stderr)

    def error(self, text: str) -> None:
        if self.console:
            self.console.print(f"[bold red]{text}[/bold red]", highlight=False)
        else:
            print(_strip_markup(text), file=sys.stderr)

    # --- hlavička ----------------------------------------------------------

    def header(self, target: TargetInfo, port_count: int, engine: str,
               concurrency: int, timeout: float) -> None:
        if self.quiet:
            return
        started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = [
            "",
            f"[bold]netscan[/bold]  {started}",
            f"cíl:      {target.ip}"
            + (f"  ({target.hostname})" if target.hostname else ""),
            f"PTR:      {target.ptr or 'není'}"
            + ("  [dim](FCrDNS ověřeno)[/dim]" if target.fcrdns_ok
               else "  [yellow](FCrDNS nesouhlasí)[/yellow]" if target.ptr
               else ""),
            f"rozsah:   {port_count} portů   timeout {timeout}s   "
            f"engine {engine}   souběžnost {concurrency}",
        ]
        if len(target.all_addresses) > 1:
            lines.append(
                f"[yellow]pozor:[/yellow] jméno ukazuje na víc adres "
                f"({', '.join(target.all_addresses)}), skenuji jen {target.ip}"
            )
        lines.append("")
        for line in lines:
            self.info(line)

    # --- progress ----------------------------------------------------------

    def progress_context(self, total: int):
        """Vrátí context manager s progress barem.

        Použití:
            with reporter.progress_context(n) as tick:
                scan_ports(..., on_result=tick)

        ``tick`` je funkce, kterou scanner volá po každém portu. Scanner tak
        vůbec neví, že nějaký progress bar existuje.
        """
        if self.quiet or not RICH_AVAILABLE:
            return _NullProgress()
        return _RichProgress(self.console, total)

    # --- tabulka výsledků --------------------------------------------------

    def results_table(self, results: Sequence[PortResult],
                      show_all: bool = False) -> None:
        rows = [r for r in results
                if show_all or r.state in (OPEN, FILTERED, ERROR)]
        if not rows:
            self.info("[dim]Žádný otevřený ani filtrovaný port.[/dim]")
            return

        if not RICH_AVAILABLE:
            _plain_table(rows)
            return

        table = Table(show_header=True, header_style="bold",
                      title_justify="left", expand=False)
        table.add_column("Port", justify="right", style="cyan", no_wrap=True)
        table.add_column("Stav", no_wrap=True)
        table.add_column("Služba", style="magenta", no_wrap=True)
        table.add_column("Odezva", justify="right", style="dim", no_wrap=True)
        table.add_column("Banner", overflow="fold")

        for r in rows:
            latency = f"{r.latency_ms:.0f} ms" if r.latency_ms else ""
            banner = r.banner or (f"[dim]{r.note}[/dim]" if r.note else "")
            table.add_row(
                str(r.port),
                f"[{STATE_STYLE[r.state]}]{STATE_LABEL[r.state]}[/]",
                r.service,
                latency,
                banner,
            )
        self.console.print(table)

    def summary(self, stats: ScanStats) -> None:
        if self.quiet:
            return
        self.info(
            f"\n[bold green]{stats.open_count} otevřených[/bold green]  "
            f"[dim]{stats.closed_count} zavřených[/dim]  "
            f"[yellow]{stats.filtered_count} filtrovaných[/yellow]  "
            f"[red]{stats.error_count} chyb[/red]   "
            f"z {stats.total} portů za {stats.duration_s:.2f} s"
        )
        if stats.duration_s > 0:
            self.info(
                f"[dim]průchodnost: {stats.total / stats.duration_s:.0f} "
                f"portů/s ({stats.engine})[/dim]\n"
            )


class _NullProgress:
    """Náhrada progress baru pro tichý režim - callback nic nedělá."""

    def __enter__(self):
        return lambda result: None

    def __exit__(self, *exc):
        return False


class _RichProgress:
    """Živý progress bar, který navíc rovnou vypisuje nalezené otevřené porty."""

    def __init__(self, console, total: int) -> None:
        self.console = console
        self.total = total
        self.progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]skenuji"),
            BarColumn(bar_width=None),
            MofNCompleteColumn(),
            TextColumn("[green]{task.fields[found]} otevřených"),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=console,
            transient=True,   # po dokončení řádek zmizí, zůstane jen tabulka
        )
        self.task_id = None
        self.found = 0

    def __enter__(self):
        self.progress.start()
        self.task_id = self.progress.add_task("scan", total=self.total, found=0)
        return self._tick

    def _tick(self, result: PortResult) -> None:
        if result.state == OPEN:
            self.found += 1
            # Otevřený port hlásíme okamžitě, ať uživatel nečeká na konec.
            self.progress.console.print(
                f"  [green]+[/green] {result.port}/tcp otevřený "
                f"[magenta]{result.service}[/magenta]"
            )
        self.progress.update(self.task_id, advance=1, found=self.found)

    def __exit__(self, *exc):
        self.progress.stop()
        return False


def _plain_table(rows: Sequence[PortResult]) -> None:
    """Fallback bez knihovny rich."""
    print(f"{'PORT':>6}  {'STAV':<11} {'SLUŽBA':<16} BANNER")
    for r in rows:
        print(f"{r.port:>6}  {STATE_LABEL[r.state]:<11} {r.service:<16} "
              f"{r.banner or r.note}")


def _strip_markup(text: str) -> str:
    """Odstraní rich značky typu [bold] pro případ, že rich není k dispozici."""
    out, depth = [], 0
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]" and depth:
            depth -= 1
        elif not depth:
            out.append(ch)
    return "".join(out)


# ==========================================================================
# EXPORT DO SOUBORU
# ==========================================================================

def build_report(target: TargetInfo, results: Sequence[PortResult],
                 stats: ScanStats) -> dict:
    """Sestaví strukturu, kterou zapisujeme do JSON.

    Do reportu patří i metadata skenu (čas, timeout, engine). Bez nich se
    výsledek za týden nedá interpretovat - "port byl filtered" znamená něco
    jiného při timeoutu 0.2 s a něco jiného při 3 s.
    """
    return {
        "scan": {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "target_input": target.raw,
            "target_ip": target.ip,
            "hostname": target.hostname,
            "ptr": target.ptr,
            "fcrdns_ok": target.fcrdns_ok,
            "all_addresses": target.all_addresses,
            **stats.to_dict(),
        },
        "results": [r.to_dict() for r in results],
    }


def write_json(path: Path, report: dict) -> None:
    """Zapíše report jako JSON. ensure_ascii=False kvůli českým znakům."""
    path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def write_csv(path: Path, report: dict) -> None:
    """Zapíše plochou tabulku do CSV.

    CSV neumí vnořená data, takže metadata skenu (IP, čas) opakujeme
    v každém řádku. Je to redundantní, ale výsledek jde rovnou nasypat
    do Excelu nebo spojit s jiným skenem.
    """
    scan = report["scan"]
    fields = ["timestamp_utc", "target_ip", "hostname", "ptr",
              "port", "state", "service", "latency_ms", "banner", "note"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in report["results"]:
            writer.writerow({
                "timestamp_utc": scan["timestamp_utc"],
                "target_ip": scan["target_ip"],
                "hostname": scan["hostname"] or "",
                "ptr": scan["ptr"] or "",
                "port": row["port"],
                "state": row["state"],
                "service": row["service"],
                "latency_ms": f"{row['latency_ms']:.1f}" if row["latency_ms"] else "",
                "banner": row["banner"],
                "note": row["note"],
            })


def export(path: Path, fmt: str, report: dict) -> None:
    """Rozcestník pro export. Formát se dá odvodit i z přípony souboru."""
    if fmt == "auto":
        fmt = "csv" if path.suffix.lower() == ".csv" else "json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "csv":
        write_csv(path, report)
    else:
        write_json(path, report)
