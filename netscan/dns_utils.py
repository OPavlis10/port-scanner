"""DNS pomocníky: dopředný překlad, reverzní překlad a rozpoznání adres.

TEORIE, KTEROU JE DOBRÉ MÍT V HLAVĚ

Dopředný překlad (jméno -> IP) se ptá na záznam typu A (IPv4) nebo AAAA
(IPv6). Resolver v operačním systému pošle UDP dotaz na port 53 svého
nakonfigurovaného DNS serveru a ten odpoví buď z cache, nebo se doptá
autoritativních serverů odshora dolů (root -> .cz -> example.cz).

Reverzní překlad (IP -> jméno) NENÍ opačné hledání v téže tabulce. Používá
speciální doménu in-addr.arpa: pro 93.184.216.34 se ptáme na PTR záznam
jména "34.216.184.93.in-addr.arpa" (oktety pozpátku, protože DNS jde
hierarchicky zprava doleva). Pro IPv6 se používá ip6.arpa a nibble notace.

Z toho plynou dvě věci, které lidi překvapují:
1. PTR záznam nemusí existovat. Většina IP adres v internetu ho nemá, nebo
   má generický tvar od poskytovatele (např. "ip-10-0-0-5.eu-west-1.compute
   .internal"). Chybějící PTR není chyba, je to normální stav.
2. PTR nemusí souhlasit s A záznamem. Kdo vlastní rozsah IP, nastavuje PTR
   nezávisle na tom, kdo vlastní doménu. Proto se dělá tzv. forward-confirmed
   reverse DNS (FCrDNS): vezmeme PTR jméno a přeložíme ho zpátky na IP.
   Pokud sedí, záznam je důvěryhodnější. Antispam filtry na tom stojí.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field


@dataclass
class TargetInfo:
    """Výsledek rozřešení cíle před samotným skenem."""

    raw: str                       # co uživatel zadal
    ip: str                        # IP adresa, na kterou budeme skenovat
    family: int                    # socket.AF_INET nebo socket.AF_INET6
    hostname: str | None = None    # jméno zadané uživatelem (pokud zadal jméno)
    ptr: str | None = None         # výsledek reverzního lookupu
    fcrdns_ok: bool | None = None  # souhlasí PTR po zpětném překladu?
    aliases: list[str] = field(default_factory=list)
    all_addresses: list[str] = field(default_factory=list)

    @property
    def is_private(self) -> bool:
        """True pro RFC1918, loopback, link-local a podobné neveřejné adresy.

        Používá se v CLI k rozhodnutí, jestli uživatele varovat, že skenuje
        cizí veřejný stroj.
        """
        addr = ipaddress.ip_address(self.ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local


class DnsError(Exception):
    """Cíl se nepodařilo přeložit na IP adresu."""


def is_ip_literal(value: str) -> bool:
    """Je zadaný řetězec už hotová IP adresa? Pak se DNS vůbec neptáme."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_target(target: str, prefer_ipv6: bool = False) -> TargetInfo:
    """Přeloží zadaný cíl (jméno nebo IP) na strukturu s IP adresou.

    Používáme ``getaddrinfo`` a ne starší ``gethostbyname``, protože
    getaddrinfo umí IPv6 a vrací rovnou i rodinu adres, kterou pak předáme
    do socketu. Sken vždy míří na JEDNU konkrétní IP - pokud jméno ukazuje
    na víc adres (load balancing, CDN), uložíme si je všechny do
    ``all_addresses``, aby si uživatel všiml, že jeho výsledek platí jen
    pro jednu z nich.
    """
    if is_ip_literal(target):
        addr = ipaddress.ip_address(target)
        family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
        info = TargetInfo(raw=target, ip=str(addr), family=family,
                          all_addresses=[str(addr)])
    else:
        try:
            # AF_UNSPEC = ať resolver vrátí IPv4 i IPv6, vybereme si sami.
            results = socket.getaddrinfo(target, None, socket.AF_UNSPEC,
                                         socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise DnsError(
                f"Jméno '{target}' se nepodařilo přeložit: {exc.strerror or exc}"
            ) from exc

        if not results:
            raise DnsError(f"Jméno '{target}' nevrátilo žádnou adresu.")

        addresses = []
        for family, _type, _proto, _canon, sockaddr in results:
            ip = sockaddr[0]
            if ip not in addresses:
                addresses.append(ip)

        wanted = socket.AF_INET6 if prefer_ipv6 else socket.AF_INET
        chosen = next((r for r in results if r[0] == wanted), results[0])
        info = TargetInfo(
            raw=target,
            ip=chosen[4][0],
            family=chosen[0],
            hostname=target,
            all_addresses=addresses,
        )

    _fill_reverse(info)
    return info


def _fill_reverse(info: TargetInfo) -> None:
    """Doplní PTR záznam a ověření FCrDNS. Selhání není fatální."""
    ptr, aliases = reverse_lookup(info.ip)
    info.ptr = ptr
    info.aliases = aliases
    if ptr:
        info.fcrdns_ok = _forward_confirms(ptr, info.ip)


def reverse_lookup(ip: str) -> tuple[str | None, list[str]]:
    """Reverzní DNS: IP -> jméno pomocí PTR záznamu.

    ``socket.gethostbyaddr`` za nás sestaví dotaz do in-addr.arpa
    (resp. ip6.arpa) a vrátí trojici (jméno, aliasy, adresy).

    Vrací (None, []) když PTR neexistuje. To je běžný, ne chybový stav,
    proto výjimku polykáme a nepropagujeme ji do skeneru.
    """
    try:
        hostname, aliases, _addrs = socket.gethostbyaddr(ip)
        return hostname, list(aliases)
    except (socket.herror, socket.gaierror, OSError):
        return None, []


def _forward_confirms(hostname: str, ip: str) -> bool:
    """Ověří FCrDNS: přeloží PTR jméno zpět a porovná s původní IP."""
    try:
        results = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC,
                                     socket.SOCK_STREAM)
    except socket.gaierror:
        return False
    return any(r[4][0] == ip for r in results)


def describe(info: TargetInfo) -> str:
    """Jednořádkový lidsky čitelný popis cíle do hlavičky výstupu."""
    parts = [info.ip]
    if info.hostname and info.hostname != info.ip:
        parts.append(f"(zadáno: {info.hostname})")
    if info.ptr:
        mark = "ověřeno" if info.fcrdns_ok else "neověřeno"
        parts.append(f"PTR: {info.ptr} [{mark}]")
    else:
        parts.append("PTR: není")
    return "  ".join(parts)
