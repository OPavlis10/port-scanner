"""Jádro skeneru: TCP connect scan ve dvou provedeních (asyncio a vlákna).

===========================================================================
CO SE VLASTNĚ DĚJE NA SÍTI
===========================================================================

TCP connect scan je nejjednodušší typ skenu: pro každý port necháme
operační systém provést kompletní three-way handshake, tedy to samé, co
dělá prohlížeč, když se připojuje na web.

    my            cíl
    |--- SYN ----->|      "chci navázat spojení, moje počáteční seq je X"
    |<-- SYN/ACK --|      "souhlasím, moje seq je Y, potvrzuji X+1"
    |--- ACK ----->|      "potvrzuji Y+1"  -> spojení je ESTABLISHED

Podle toho, co přijde zpátky, rozlišujeme tři stavy:

  OPEN      Přišlo SYN/ACK. Na portu naslouchá proces a přijal spojení.
            Jádro dokončí handshake, my dostaneme funkční socket.

  CLOSED    Přišlo RST (reset). Cíl je živý a dosažitelný, ale na tom portu
            nikdo neposlouchá. Jádro cíle slušně odpoví "tady nic není".
            V Pythonu se to projeví jako ConnectionRefusedError.

  FILTERED  Nepřišlo nic a vypršel timeout. Někde po cestě (firewall na
            cíli nebo mezi námi) paket beze slova zahodil - politika DROP.
            Nevíme, jestli je port otevřený nebo zavřený, jen že k němu
            nedohlédneme. Stejně se projeví i ztráta paketu na přetížené
            lince, proto se filtered nálezy vyplatí ověřit opakováním.

Zvlášť ještě rozlišujeme ERROR: cíl je nedosažitelný (ICMP host/network
unreachable), došly nám sockety, nebo síť není k dispozici. To není
vlastnost portu, ale vlastnost cesty, a je zbytečné pak skenovat dál.

Nevýhoda connect scanu: dokončený handshake se na cíli zapíše do logu
aplikace, protože aplikace spojení skutečně přijme. Proto existuje SYN scan
(viz syn_scan.py), který handshake nikdy nedokončí.

===========================================================================
ASYNCIO vs. VLÁKNA - proč jsou tu obě
===========================================================================

Sken portů je čistě I/O-bound úloha. Procesor nedělá prakticky nic, 99,9 %
času se čeká na odpověď ze sítě. To je zásadní, protože Python má GIL
(Global Interpreter Lock) - v jednom procesu může bytekód vykonávat jen
jedno vlákno naráz. U výpočetní úlohy by proto vlákna nepomohla vůbec.
U I/O ale vlákno GIL pouští pokaždé, když čeká na socket, takže vlákna
fungují dobře i tady.

Vlákna (ThreadPoolExecutor):
  + kód je obyčejný, synchronní, snadno se ladí a krokuje
  + funguje s libovolnou blokující knihovnou
  - každé vlákno má vlastní zásobník (v Linuxu typicky 8 MB virtuální
    paměti, reálně desítky kB) a přepnutí kontextu dělá jádro
  - rozumný strop je řádově stovky vláken; 5000 vláken systém neunese

Asyncio:
  + všechno běží v jednom vlákně, souběžnost dělá event loop nad
    epoll/kqueue - jeden systémový mechanismus hlídá tisíce socketů naráz
  + jedna "korutina" stojí jednotky kB, 5000 souběžných spojení je běžné
  + žádné zámky, protože přepnutí nastane jen na ``await`` - přesně vidíme,
    kde nám může jiná úloha vlézt do cesty
  - nakazí celý kód (``async def``, ``await``), knihovna musí být async
  - jedno zapomenuté blokující volání zastaví celý event loop

VOLBA: výchozí engine je asyncio, protože sken 65 535 portů je přesně ten
případ, kde chceme tisíce souběžných čekání a kde vlákna narazí na strop.
Threadový engine nechávám v kódu záměrně - dá se přepnout přepínačem
``--engine threads`` a změřit rozdíl na stejném cíli. To je zajímavější
než mi věřit na slovo.
"""

from __future__ import annotations

import asyncio
import errno
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from typing import Callable, Iterable, Sequence

from .services import probe_for, service_name

# --- stavy portu ----------------------------------------------------------
OPEN = "open"
CLOSED = "closed"
FILTERED = "filtered"
ERROR = "error"

# Kolik bajtů banneru maximálně přečteme. Víc nepotřebujeme a chceme se
# bránit tomu, aby nás server zaplavil daty.
BANNER_BYTES = 512


@dataclass
class PortResult:
    """Výsledek testu jednoho portu."""

    port: int
    state: str
    service: str
    banner: str = ""
    latency_ms: float | None = None
    note: str = ""          # důvod u stavu error, případně poznámka

    @property
    def is_open(self) -> bool:
        return self.state == OPEN

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanStats:
    """Souhrnná čísla o průběhu skenu."""

    total: int = 0
    open_count: int = 0
    closed_count: int = 0
    filtered_count: int = 0
    error_count: int = 0
    duration_s: float = 0.0
    engine: str = ""
    concurrency: int = 0

    def add(self, result: PortResult) -> None:
        self.total += 1
        if result.state == OPEN:
            self.open_count += 1
        elif result.state == CLOSED:
            self.closed_count += 1
        elif result.state == FILTERED:
            self.filtered_count += 1
        else:
            self.error_count += 1

    def to_dict(self) -> dict:
        return asdict(self)


# Chyby, které znamenají "cíl nebo síť je nedosažitelná", ne "port je zavřený".
FATAL_ERRNOS = {
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    errno.ENETDOWN,
    errno.EHOSTDOWN,
}


def _sanitize_banner(raw: bytes) -> str:
    """Převede syrové bajty banneru na bezpečný jednořádkový text.

    PROČ: banner je vstup od cizího serveru. Může obsahovat ANSI escape
    sekvence, které by nám rozhodily terminál (a v krajním případě jsou
    zneužitelné), nulové bajty nebo neplatné UTF-8. Proto dekódujeme
    tolerantně a necháme jen tisknutelné znaky.
    """
    text = raw.decode("utf-8", errors="replace")
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(cleaned.split())[:200]


def _classify_oserror(exc: OSError) -> tuple[str, str]:
    """Rozhodne, jestli je chyba socketu 'closed', 'filtered' nebo 'error'."""
    if isinstance(exc, ConnectionRefusedError):
        # Přišel RST - cíl žije, port je zavřený.
        return CLOSED, ""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return FILTERED, ""
    if exc.errno in FATAL_ERRNOS:
        return ERROR, exc.strerror or str(exc)
    if exc.errno == errno.EMFILE:
        # Došly file descriptory - snížit --concurrency nebo zvýšit ulimit -n.
        return ERROR, "došly file descriptory (sniž --concurrency)"
    if isinstance(exc, ConnectionResetError):
        # Spojení navázáno a hned resetováno - port byl otevřený.
        return OPEN, "spojení resetováno serverem"
    return ERROR, exc.strerror or str(exc)


# ==========================================================================
# ASYNCIO ENGINE
# ==========================================================================

async def _probe_port_async(host: str, port: int, timeout: float,
                            want_banner: bool,
                            semaphore: asyncio.Semaphore) -> PortResult:
    """Otestuje jeden port pomocí asyncio.

    Semafor omezuje počet SOUBĚŽNĚ otevřených socketů. Bez něj bychom pro
    65 535 portů vytvořili 65 535 socketů naráz a operační systém by nám
    došel file descriptory (typický limit je 1024 nebo 8192).
    """
    async with semaphore:
        started = time.perf_counter()
        try:
            # open_connection interně udělá socket() + connect() neblokujícím
            # způsobem a zaregistruje ho do event loopu. wait_for je náš
            # timeout - bez něj bychom u zafiltrovaného portu čekali na
            # systémový timeout, který bývá i 130 sekund.
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        except asyncio.TimeoutError:
            return PortResult(port, FILTERED, service_name(port))
        except OSError as exc:
            state, note = _classify_oserror(exc)
            return PortResult(port, state, service_name(port), note=note)

        latency = (time.perf_counter() - started) * 1000
        banner = ""
        try:
            if want_banner:
                banner = await _grab_banner_async(reader, writer, port, timeout)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

        return PortResult(port, OPEN, service_name(port), banner, latency)


async def _grab_banner_async(reader: asyncio.StreamReader,
                             writer: asyncio.StreamWriter,
                             port: int, timeout: float) -> str:
    """Získá banner z otevřeného spojení.

    DVĚ TŘÍDY PROTOKOLŮ - proto dva pokusy:

    1. "Server mluví první": SSH, FTP, SMTP, POP3, VNC, MySQL pošlou uvítací
       řetězec hned po handshaku. Stačí číst. SSH třeba pošle
       "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", což prozradí i distribuci.

    2. "Klient mluví první": HTTP, HTTPS, PostgreSQL čekají na požadavek.
       Kdybychom jen četli, dočkáme se timeoutu. Proto pošleme probe
       (u HTTP hlavičku HEAD) a čteme až potom.

    Poznámka k TLS portům (443, 993, ...): posíláme plain text do TLS
    endpointu, server nám odpoví TLS alertem nebo spojení zavře. Banner
    tedy bude prázdný. Pro čtení certifikátu by bylo potřeba udělat
    TLS handshake - to je logický další krok, až budeš chtít projekt
    rozšířit.
    """
    first_timeout = min(timeout, 1.5)
    try:
        data = await asyncio.wait_for(reader.read(BANNER_BYTES), first_timeout)
        if data:
            return _sanitize_banner(data)
    except (asyncio.TimeoutError, OSError):
        pass

    # Server mlčí -> zkusíme ho vyprovokovat.
    try:
        writer.write(probe_for(port))
        await writer.drain()
        data = await asyncio.wait_for(reader.read(BANNER_BYTES), first_timeout)
        return _sanitize_banner(data) if data else ""
    except (asyncio.TimeoutError, OSError):
        return ""


async def _scan_async(host: str, ports: Sequence[int], timeout: float,
                      concurrency: int, want_banner: bool,
                      on_result: Callable[[PortResult], None] | None
                      ) -> list[PortResult]:
    semaphore = asyncio.Semaphore(concurrency)
    tasks = [
        asyncio.create_task(
            _probe_port_async(host, port, timeout, want_banner, semaphore)
        )
        for port in ports
    ]

    results: list[PortResult] = []
    try:
        # as_completed vrací výsledky v pořadí, v jakém DOBÍHAJÍ, ne v pořadí
        # zadání. Díky tomu můžeme hlásit průběh v reálném čase.
        for coro in asyncio.as_completed(tasks):
            result = await coro
            results.append(result)
            if on_result:
                on_result(result)
    except (KeyboardInterrupt, asyncio.CancelledError):
        for task in tasks:
            task.cancel()
        raise

    results.sort(key=lambda r: r.port)
    return results


# ==========================================================================
# THREAD ENGINE
# ==========================================================================

def _probe_port_thread(host: str, port: int, timeout: float,
                       want_banner: bool, family: int) -> PortResult:
    """Blokující varianta téhož testu, spouštěná v poolu vláken."""
    started = time.perf_counter()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        # connect() vlákno uspí, dokud handshake neskončí nebo nevyprší
        # timeout. Právě během tohoto čekání vlákno pouští GIL, takže
        # ostatní vlákna mohou pracovat.
        sock.connect((host, port))
    except OSError as exc:
        sock.close()
        state, note = _classify_oserror(exc)
        return PortResult(port, state, service_name(port), note=note)

    latency = (time.perf_counter() - started) * 1000
    banner = ""
    try:
        if want_banner:
            banner = _grab_banner_thread(sock, port, timeout)
    finally:
        sock.close()
    return PortResult(port, OPEN, service_name(port), banner, latency)


def _grab_banner_thread(sock: socket.socket, port: int, timeout: float) -> str:
    """Stejná logika jako _grab_banner_async, jen s blokujícím socketem."""
    sock.settimeout(min(timeout, 1.5))
    try:
        data = sock.recv(BANNER_BYTES)
        if data:
            return _sanitize_banner(data)
    except OSError:
        pass
    try:
        sock.sendall(probe_for(port))
        data = sock.recv(BANNER_BYTES)
        return _sanitize_banner(data) if data else ""
    except OSError:
        return ""


def _scan_threads(host: str, ports: Sequence[int], timeout: float,
                  workers: int, want_banner: bool, family: int,
                  on_result: Callable[[PortResult], None] | None
                  ) -> list[PortResult]:
    results: list[PortResult] = []
    # Víc než ~500 vláken už nedává smysl: režie přepínání kontextu převáží
    # zisk. Proto strop, i když uživatel zadá vyšší číslo.
    workers = max(1, min(workers, 500))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_probe_port_thread, host, port, timeout,
                        want_banner, family): port
            for port in ports
        }
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            if on_result:
                on_result(result)

    results.sort(key=lambda r: r.port)
    return results


# ==========================================================================
# VEŘEJNÉ API
# ==========================================================================

def scan_ports(host: str, ports: Iterable[int], *,
               timeout: float = 1.0,
               concurrency: int = 500,
               engine: str = "asyncio",
               want_banner: bool = True,
               family: int = socket.AF_INET,
               on_result: Callable[[PortResult], None] | None = None
               ) -> tuple[list[PortResult], ScanStats]:
    """Provede TCP connect scan zadaných portů a vrátí výsledky se statistikou.

    Parametry:
        host        IP adresa cíle (jméno už musí být přeložené - sken se
                    má ptát DNS jen jednou, ne u každého portu)
        ports       iterovatelná čísla portů
        timeout     kolik sekund čekáme na odpověď, než port označíme
                    za filtered; v LAN stačí 0.3, přes internet 1-2 s
        concurrency počet souběžných spojení (asyncio) nebo vláken (threads)
        engine      "asyncio" nebo "threads"
        want_banner zkoušet po připojení přečíst banner
        family      socket.AF_INET / AF_INET6, musí odpovídat adrese
        on_result   callback volaný po každém dokončeném portu - používá
                    ho progress bar; díky němu je scanner nezávislý na
                    tom, jak se výsledky zobrazují
    """
    port_list = list(ports)
    stats = ScanStats(engine=engine, concurrency=concurrency)
    started = time.perf_counter()

    if engine == "threads":
        results = _scan_threads(host, port_list, timeout, concurrency,
                                want_banner, family, on_result)
    elif engine == "asyncio":
        results = asyncio.run(
            _scan_async(host, port_list, timeout, concurrency,
                        want_banner, on_result)
        )
    else:
        raise ValueError(f"Neznámý engine: {engine!r}")

    stats.duration_s = time.perf_counter() - started
    for result in results:
        stats.add(result)
    return results, stats
