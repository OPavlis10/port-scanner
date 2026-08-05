"""Mapování čísel portů na názvy služeb a probe řetězce pro banner grabbing.

PROČ vlastní tabulka a ne jen ``socket.getservbyport()``:
Standardní funkce čte systémový soubor /etc/services, jehož obsah se liší
mezi Linuxem, macOS a Windows. Pro nástroj, který má dávat stejný výstup
všude, je lepší mít malý vlastní slovník a systémovou databázi použít až
jako fallback pro porty, které v tabulce nemáme.

DŮLEŽITÉ POCHOPENÍ: číslo portu NIC negarantuje. Port je jen 16bitové číslo
v TCP hlavičce (0-65535), které operační systém používá k rozlišení, kterému
procesu doručit příchozí segment. Že na portu 22 běží SSH je pouhá konvence
(IANA registrace). Kdokoli může na port 22 posadit webserver. Proto je
odhad podle portu vždy jen HYPOTÉZA, kterou ověřujeme až banner grabbingem.
"""

from __future__ import annotations

import socket

# Porty, které stojí za to znát zpaměti. Komentář u každého říká, co se na
# nich reálně děje na drátě, protože to je smysl tohoto projektu.
COMMON_SERVICES: dict[int, str] = {
    20: "ftp-data",     # datový kanál FTP (aktivní režim, server -> klient)
    21: "ftp",          # řídicí kanál FTP, textový protokol, server mluví první
    22: "ssh",          # SSH, server pošle verzi ("SSH-2.0-...") ještě před šifrováním
    23: "telnet",       # nešifrovaný vzdálený terminál, dnes už jen na starých zařízeních
    25: "smtp",         # odesílání pošty, server mluví první ("220 mail.example.com ESMTP")
    53: "domain",       # DNS - na TCP se používá pro zone transfer a odpovědi > 512 B
    67: "dhcp-server",  # UDP, TCP sken ho nenajde
    68: "dhcp-client",
    69: "tftp",         # UDP
    80: "http",         # server mlčí, dokud nepošleme požadavek
    110: "pop3",
    111: "rpcbind",
    123: "ntp",         # UDP
    135: "msrpc",       # Windows RPC endpoint mapper
    137: "netbios-ns",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",        # UDP
    389: "ldap",
    443: "https",       # HTTP uvnitř TLS - plain-text probe nic nevrátí
    445: "microsoft-ds",  # SMB, sdílení souborů ve Windows
    465: "smtps",
    514: "syslog",
    587: "submission",  # SMTP pro odesílání od klientů
    631: "ipp",         # tiskový protokol (CUPS)
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "ms-sql-s",
    1521: "oracle",
    1723: "pptp",
    2049: "nfs",
    2375: "docker",     # nešifrované Docker API - častý nález v laboratořích
    2376: "docker-tls",
    3000: "http-alt",   # typicky vývojový server (Node, Rails, Grafana)
    3306: "mysql",      # server mluví první, banner obsahuje verzi serveru
    3389: "ms-wbt-server",  # RDP
    4444: "krb524",
    5000: "upnp/http-alt",
    5060: "sip",
    5432: "postgresql",  # server čeká na startup packet, banner nedostaneme
    5900: "vnc",         # server mluví první ("RFB 003.008")
    5985: "wsman",       # WinRM HTTP
    5986: "wsmans",      # WinRM HTTPS
    6379: "redis",       # bez autentizace ochotně odpoví na PING
    6667: "irc",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9000: "http-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

# Prvních 100 nejčastěji otevřených portů (zhruba podle statistik nmapu).
# Používá se pro rychlý sken ``-p top``.
TOP_PORTS: tuple[int, ...] = (
    7, 20, 21, 22, 23, 25, 26, 53, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543,
    544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028,
    1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717,
    3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
    5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6379, 6646, 7070, 8000,
    8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000, 27017, 32768,
    49152, 49153, 49154, 49155, 49156, 49157,
)

# Probe = data, která pošleme, když server sám nic neřekne.
# Vysvětlení principu je v scanner.py u funkce grab_banner.
HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: scan\r\nUser-Agent: netscan-edu\r\n\r\n"

PROBES: dict[int, bytes] = {
    80: HTTP_PROBE,
    81: HTTP_PROBE,
    591: HTTP_PROBE,
    3000: HTTP_PROBE,
    5000: HTTP_PROBE,
    8000: HTTP_PROBE,
    8008: HTTP_PROBE,
    8080: HTTP_PROBE,
    8081: HTTP_PROBE,
    8888: HTTP_PROBE,
    9000: HTTP_PROBE,
    9200: HTTP_PROBE,
    6379: b"PING\r\n",          # Redis odpoví "+PONG", pokud nemá heslo
    11211: b"version\r\n",      # memcached vrátí "VERSION 1.6.x"
}

# Fallback probe pro neznámé porty. Prázdný řádek často donutí textové
# protokoly odpovědět chybovou hláškou, která prozradí, co za software běží.
GENERIC_PROBE = b"\r\n"


def service_name(port: int) -> str:
    """Vrátí pravděpodobný název služby pro daný port.

    Pořadí: vlastní tabulka -> systémová databáze -> "unknown".
    Návratová hodnota je odhad, ne fakt (viz docstring modulu).
    """
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        # getservbyport vyhodí výjimku, když port v /etc/services není.
        return "unknown"


def probe_for(port: int) -> bytes:
    """Vrátí data, která se pošlou serveru, pokud sám nezačne mluvit."""
    return PROBES.get(port, GENERIC_PROBE)
