"""netscan - výukový skener TCP portů.

Balíček je rozdělený na moduly podle odpovědnosti:
    services.py          tabulka portů a služeb, probe řetězce
    dns_utils.py         dopředný a reverzní DNS překlad
    scanner.py           TCP connect scan (asyncio + vlákna), banner grabbing
    syn_scan.py          bonus: half-open SYN scan přes scapy
    output_formatter.py  tabulka, progress bar, export do JSON/CSV
    cli.py               argparse a propojení všeho dohromady
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
