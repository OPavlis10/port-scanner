"""Vstupní bod programu: parsování argumentů a orchestrace ostatních modulů.

CLI záměrně neobsahuje žádnou síťovou logiku. Jeho úkol je:
  1. přečíst a validovat argumenty,
  2. přeložit cíl přes dns_utils,
  3. ověřit, že uživatel má cíl skenovat povolený,
  4. zavolat scanner (nebo syn_scan),
  5. předat výsledky output_formatteru.

Díky tomu jde scanner použít i jako knihovnu ve vlastním skriptu:
    from netscan.scanner import scan_ports
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
from pathlib import Path

from . import __version__
from .dns_utils import DnsError, TargetInfo, resolve_target
from .output_formatter import Reporter, build_report, export
from .scanner import scan_ports
from .services import TOP_PORTS

LEGAL_NOTICE = (
    "Skenování portů cizích systémů může být podle právního řádu "
    "posuzováno jako neoprávněný přístup. Nástroj používej výhradně "
    "na vlastní síti, ve vlastní laboratoři nebo tam, kde máš písemný "
    "souhlas provozovatele."
)


def parse_ports(spec: str) -> list[int]:
    """Rozparsuje zadání portů na seřazený seznam bez duplicit.

    Podporované tvary:
        80              jeden port
        22,80,443       výčet
        1-1024          rozsah
        1-100,443,8000-8100   kombinace
        top             prvních 100 nejčastějších portů
        all nebo -      všech 65535 portů

    Validace je tu proto, že překlep typu "-p 1-70000" by jinak skončil
    až nesrozumitelnou chybou ze socketu.
    """
    spec = spec.strip().lower()
    if spec == "top":
        return sorted(TOP_PORTS)
    if spec in {"all", "-", "1-65535"}:
        return list(range(1, 65536))

    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, _, end_s = chunk.partition("-")
            try:
                start, end = int(start_s), int(end_s)
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"Neplatný rozsah portů: {chunk!r}"
                ) from None
            if start > end:
                start, end = end, start
            _validate_port(start)
            _validate_port(end)
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(chunk)
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"Neplatné číslo portu: {chunk!r}"
                ) from None
            _validate_port(port)
            ports.add(port)

    if not ports:
        raise argparse.ArgumentTypeError("Nebyl zadán žádný port.")
    return sorted(ports)


def _validate_port(port: int) -> None:
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(
            f"Port {port} je mimo rozsah 1-65535."
        )


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Není číslo: {value!r}") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("Hodnota musí být větší než 0.")
    return number


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Není celé číslo: {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError("Hodnota musí být alespoň 1.")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="Výukový skener TCP portů s rozpoznáním služeb, "
                    "banner grabbingem a reverzním DNS.",
        epilog=LEGAL_NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target",
                        help="IP adresa nebo jméno hosta (např. 192.168.1.1)")
    parser.add_argument("-p", "--ports", default="top", type=parse_ports,
                        help="rozsah portů: 1-1024, 22,80,443, 'top' "
                             "(100 nejčastějších) nebo 'all' (výchozí: top)")
    parser.add_argument("-t", "--timeout", default=1.0, type=positive_float,
                        help="timeout jednoho pokusu v sekundách "
                             "(výchozí: 1.0; v LAN stačí 0.3)")
    parser.add_argument("-c", "--concurrency", default=500, type=positive_int,
                        help="počet souběžných spojení, u enginu threads "
                             "počet vláken (výchozí: 500)")
    parser.add_argument("--engine", choices=("asyncio", "threads"),
                        default="asyncio",
                        help="způsob paralelizace (výchozí: asyncio)")
    parser.add_argument("--syn", action="store_true",
                        help="bonus: SYN scan přes scapy, vyžaduje root")
    parser.add_argument("--no-banner", action="store_true",
                        help="nezkoušet číst bannery (rychlejší, méně stopy)")
    parser.add_argument("--show-closed", action="store_true",
                        help="vypsat i zavřené porty")
    parser.add_argument("-6", "--ipv6", action="store_true",
                        help="preferovat IPv6 adresu, pokud jméno má obě")
    parser.add_argument("-o", "--output", type=Path, metavar="SOUBOR",
                        help="uložit výsledky do souboru")
    parser.add_argument("--format", choices=("auto", "json", "csv"),
                        default="auto",
                        help="formát exportu (výchozí: podle přípony)")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="jen tabulka výsledků, bez hlavičky a progressu")
    parser.add_argument("--no-color", action="store_true",
                        help="vypnout barvy (pro přesměrování do souboru)")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="potvrdit, že mám oprávnění cíl skenovat "
                             "(přeskočí interaktivní dotaz)")
    parser.add_argument("--version", action="version",
                        version=f"netscan {__version__}")
    return parser


def confirm_authorization(target: TargetInfo, reporter: Reporter,
                          assume_yes: bool) -> bool:
    """Pojistka proti neúmyslnému skenu cizího stroje.

    U neveřejných adres (RFC1918, loopback) se neptáme - tam je téměř jisté,
    že jde o vlastní síť. U veřejné IP vyžadujeme potvrzení. Je to slabá
    technická překážka, kterou lze obejít přepínačem, ale to je záměr:
    smyslem je donutit uživatele si to uvědomit, ne mu v tom bránit.
    """
    if target.is_private or assume_yes:
        return True
    reporter.warn(f"\nCíl {target.ip} je veřejná adresa.")
    reporter.warn(LEGAL_NOTICE)
    if not sys.stdin.isatty():
        reporter.error("Neinteraktivní běh: potvrď oprávnění přepínačem -y.")
        return False
    try:
        answer = input("Mám k tomuto cíli oprávnění (ano/ne)? ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in {"ano", "a", "yes", "y"}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    reporter = Reporter(quiet=args.quiet, no_color=args.no_color)

    # --- 1. překlad cíle --------------------------------------------------
    try:
        target = resolve_target(args.target, prefer_ipv6=args.ipv6)
    except DnsError as exc:
        reporter.error(f"Chyba DNS: {exc}")
        return 2
    except ValueError as exc:
        reporter.error(f"Neplatný cíl: {exc}")
        return 2

    # --- 2. kontrola oprávnění -------------------------------------------
    if not confirm_authorization(target, reporter, args.yes):
        reporter.error("Sken zrušen.")
        return 3

    ports = args.ports
    reporter.header(target, len(ports),
                    "syn(scapy)" if args.syn else args.engine,
                    args.concurrency, args.timeout)

    # --- 3. samotný sken --------------------------------------------------
    try:
        with reporter.progress_context(len(ports)) as tick:
            if args.syn:
                from .syn_scan import NeedRoot, ScapyMissing, syn_scan
                try:
                    results, stats = syn_scan(
                        target.ip, ports, timeout=args.timeout, on_result=tick
                    )
                except (ScapyMissing, NeedRoot) as exc:
                    reporter.error(str(exc))
                    return 4
            else:
                results, stats = scan_ports(
                    target.ip, ports,
                    timeout=args.timeout,
                    concurrency=args.concurrency,
                    engine=args.engine,
                    want_banner=not args.no_banner,
                    family=target.family,
                    on_result=tick,
                )
    except KeyboardInterrupt:
        reporter.error("\nPřerušeno uživatelem.")
        return 130
    except PermissionError as exc:
        reporter.error(f"Nedostatečná oprávnění: {exc}")
        return 4
    except OSError as exc:
        reporter.error(f"Chyba sítě: {exc}")
        return 5

    # --- 4. výstup --------------------------------------------------------
    reporter.results_table(results, show_all=args.show_closed)
    reporter.summary(stats)

    if stats.error_count and stats.error_count == stats.total:
        reporter.error("Všechny porty skončily chybou - cíl je nejspíš "
                       "nedosažitelný. Zkontroluj adresu a routování.")
        return 5

    if args.output:
        report = build_report(target, results, stats)
        try:
            export(args.output, args.format, report)
        except OSError as exc:
            reporter.error(f"Nepodařilo se zapsat {args.output}: {exc}")
            return 6
        reporter.info(f"[dim]Uloženo do {args.output}[/dim]")

    return 0


if __name__ == "__main__":
    sys.exit(main())
