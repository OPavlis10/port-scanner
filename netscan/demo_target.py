"""Bezpečný cvičný cíl: nastartuje pár naslouchajících portů na 127.0.0.1.

Smysl: mít na čem sken zkoušet, aniž bys sáhl na cizí stroj. Skript otevře
několik portů na loopbacku, každý s jiným chováním, abys viděl rozdíl mezi
protokolem, kde mluví první server, a protokolem, kde mluví první klient.

Spuštění:
    python demo_target.py            # v jednom terminálu
    python -m netscan 127.0.0.1 -p 2121,2525,8080,9999 -t 0.5   # ve druhém

Očekávaný výsledek:
    2121  banner přijde sám (jako FTP)
    2525  banner přijde sám (jako SMTP)
    8080  banner až po našem HTTP dotazu
    9999  otevřený, ale mlčí -> prázdný banner (takhle se chová hodně
          binárních protokolů)
    ostatní porty v rozsahu = zavřené (loopback pošle RST okamžitě)
"""

from __future__ import annotations

import socket
import threading

# port -> uvítací banner (None = server mlčí a jen přijme spojení)
LISTENERS: dict[int, bytes | None] = {
    2121: b"220 demo-ftp Server ready\r\n",
    2525: b"220 demo.local ESMTP Postfix (demo)\r\n",
    8080: None,   # obsloužíme jako HTTP níže
    9999: None,   # mlčící služba
}


def serve(port: int, banner: bytes | None) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # SO_REUSEADDR: po ukončení zůstává port chvíli ve stavu TIME_WAIT,
    # bez tohoto příznaku by šel skript spustit znovu až za dvě minuty.
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    while True:
        try:
            conn, _addr = srv.accept()
        except OSError:
            return
        threading.Thread(target=_handle, args=(conn, port, banner),
                         daemon=True).start()


def _handle(conn: socket.socket, port: int, banner: bytes | None) -> None:
    with conn:
        conn.settimeout(2)
        try:
            if banner:
                conn.sendall(banner)
            elif port == 8080:
                # Klient mluví první: počkáme na požadavek a teprve pak
                # odpovíme. Přesně tohle dělá každý webserver.
                conn.recv(1024)
                conn.sendall(
                    b"HTTP/1.0 200 OK\r\nServer: demo-http/0.1\r\n"
                    b"Content-Length: 2\r\n\r\nok"
                )
            else:
                conn.recv(1024)  # mlčící služba: nic neposílá
        except OSError:
            pass


def main() -> None:
    for port, banner in LISTENERS.items():
        threading.Thread(target=serve, args=(port, banner), daemon=True).start()
    print("Cvičné porty na 127.0.0.1: " +
          ", ".join(str(p) for p in LISTENERS))
    print("Ukonči klávesou Ctrl+C.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nKonec.")


if __name__ == "__main__":
    main()
