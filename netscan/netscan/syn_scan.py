"""BONUS: SYN scan (half-open scan) pomocí knihovny scapy.

===========================================================================
V ČEM SE LIŠÍ OD CONNECT SCANU
===========================================================================

Connect scan nechává handshake dokončit operační systém. SYN scan si paket
staví sám a handshake schválně NEDOKONČÍ:

    my            cíl
    |--- SYN ----->|
    |<-- SYN/ACK --|   port je otevřený
    |--- RST ----->|   místo ACK pošleme reset a spojení zrušíme

Praktický rozdíl: aplikace na cíli spojení nikdy nedostane (accept() se
nezavolá), takže se typicky nezapíše do jejího logu. Firewall a IDS to
samozřejmě vidí. Historicky se tomu říkalo "stealth scan", dnes je to
označení spíš zavádějící - každý rozumný monitoring půlotevřená spojení
detekuje.

Odpovědi a jejich význam:
    SYN/ACK (flags 0x12)  -> OPEN
    RST/ACK (flags 0x14)  -> CLOSED
    žádná odpověď         -> FILTERED (paket zahozen firewallem)
    ICMP type 3 code 1,2,3,9,10,13 -> FILTERED (administrativně zakázáno)

===========================================================================
PROČ TO POTŘEBUJE ROOT
===========================================================================

Abychom mohli poslat vlastnoručně poskládaný TCP paket, potřebujeme raw
socket (AF_PACKET / SOCK_RAW). Normální socket API nám nedovolí nastavit
příznaky v TCP hlavičce - to dělá jádro. Raw sockety jsou vyhrazené rootu
(nebo procesu s capability CAP_NET_RAW), protože s nimi jde podvrhnout
zdrojovou adresu a obecně obejít síťový stack.

Spuštění: ``sudo python -m netscan 192.168.1.10 -p top --syn``
Na Linuxu jde místo sudo dát jednorázově:
    sudo setcap cap_net_raw+ep $(readlink -f $(which python3))

POZOR: jádro o našem podvrženém SYN nic neví. Když přijde SYN/ACK, jádro
usoudí, že jde o paket k neexistujícímu spojení, a samo pošle RST. To nám
v tomhle případě vyhovuje (spojení se zavře), ale je dobré vědět, že ten
RST posílá operační systém, ne scapy.
"""

from __future__ import annotations

from typing import Callable, Sequence

from .scanner import CLOSED, FILTERED, OPEN, PortResult, ScanStats
from .services import service_name


class ScapyMissing(RuntimeError):
    """Scapy není nainstalované."""


class NeedRoot(RuntimeError):
    """Raw sockety vyžadují root / CAP_NET_RAW."""


def _require_scapy():
    try:
        # Import je uvnitř funkce schválně: scapy je volitelná závislost
        # a jeho import trvá skoro sekundu. Nechceme zdržovat běžný sken.
        from scapy.all import IP, ICMP, TCP, conf, sr  # noqa: F401
        return IP, ICMP, TCP, conf, sr
    except ImportError as exc:
        raise ScapyMissing(
            "SYN scan potřebuje scapy. Nainstaluj: pip install scapy"
        ) from exc


def _check_privileges() -> None:
    import os
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise NeedRoot(
            "SYN scan potřebuje raw sockety, spusť nástroj přes sudo "
            "(nebo použij výchozí connect scan bez --syn)."
        )


def syn_scan(host: str, ports: Sequence[int], *,
             timeout: float = 1.0,
             retries: int = 0,
             on_result: Callable[[PortResult], None] | None = None
             ) -> tuple[list[PortResult], ScanStats]:
    """Provede SYN scan a vrátí stejnou strukturu jako connect scan.

    Návratový typ je záměrně shodný s ``scanner.scan_ports``, aby zbytek
    programu (tabulka, export) nemusel vědět, kterou metodou se skenovalo.
    """
    import time

    IP, ICMP, TCP, conf, sr = _require_scapy()
    _check_privileges()
    conf.verb = 0  # scapy jinak vypisuje vlastní hlášky do konzole

    stats = ScanStats(engine="syn(scapy)", concurrency=len(ports))
    started = time.perf_counter()

    # sr() posílá všechny pakety naráz a sbírá odpovědi - to je paralelizace
    # na úrovni paketů, žádná vlákna ani asyncio nejsou potřeba. Zdrojový
    # port necháme scapy vygenerovat náhodně.
    packets = IP(dst=host) / TCP(dport=list(ports), flags="S")
    answered, unanswered = sr(packets, timeout=timeout, retry=retries)

    results: dict[int, PortResult] = {}

    for sent, received in answered:
        port = sent[TCP].dport
        if received.haslayer(TCP):
            flags = int(received[TCP].flags)
            if flags & 0x12 == 0x12:        # SYN + ACK
                state, note = OPEN, ""
            elif flags & 0x04:              # RST
                state, note = CLOSED, ""
            else:
                state, note = FILTERED, f"neobvyklé příznaky 0x{flags:02x}"
        elif received.haslayer(ICMP):
            icmp = received[ICMP]
            state = FILTERED
            note = f"ICMP type {int(icmp.type)} code {int(icmp.code)}"
        else:
            state, note = FILTERED, "neznámá odpověď"
        results[port] = PortResult(port, state, service_name(port), note=note)

    for sent in unanswered:
        port = sent[TCP].dport
        results[port] = PortResult(port, FILTERED, service_name(port),
                                   note="bez odpovědi")

    ordered = [results[p] for p in sorted(results)]
    for result in ordered:
        if on_result:
            on_result(result)
        stats.add(result)
    stats.duration_s = time.perf_counter() - started
    return ordered, stats
