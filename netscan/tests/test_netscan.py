"""Testy bez závislosti na síti (kromě loopbacku).

Spuštění z kořene projektu:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import argparse
import socket
import threading
import unittest

from netscan.cli import parse_ports
from netscan.dns_utils import is_ip_literal, resolve_target
from netscan.scanner import CLOSED, OPEN, _sanitize_banner, scan_ports
from netscan.services import service_name


class TestPortParsing(unittest.TestCase):
    def test_single(self):
        self.assertEqual(parse_ports("80"), [80])

    def test_list_and_range(self):
        self.assertEqual(parse_ports("22,80,1-3"), [1, 2, 3, 22, 80])

    def test_duplicates_removed(self):
        self.assertEqual(parse_ports("80,80,80"), [80])

    def test_reversed_range(self):
        self.assertEqual(parse_ports("5-3"), [3, 4, 5])

    def test_top(self):
        self.assertIn(443, parse_ports("top"))

    def test_all(self):
        self.assertEqual(len(parse_ports("all")), 65535)

    def test_out_of_range(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            parse_ports("70000")

    def test_garbage(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            parse_ports("abc")


class TestServices(unittest.TestCase):
    def test_known(self):
        self.assertEqual(service_name(22), "ssh")

    def test_unknown_never_raises(self):
        self.assertIsInstance(service_name(64321), str)


class TestDns(unittest.TestCase):
    def test_ip_literal(self):
        self.assertTrue(is_ip_literal("192.168.0.1"))
        self.assertTrue(is_ip_literal("::1"))
        self.assertFalse(is_ip_literal("example.com"))

    def test_loopback_is_private(self):
        info = resolve_target("127.0.0.1")
        self.assertTrue(info.is_private)
        self.assertEqual(info.ip, "127.0.0.1")


class TestBannerSanitize(unittest.TestCase):
    def test_strips_control_chars(self):
        self.assertEqual(_sanitize_banner(b"SSH-2.0\r\n\x00OK"), "SSH-2.0 OK")

    def test_invalid_utf8_does_not_crash(self):
        self.assertIsInstance(_sanitize_banner(b"\xff\xfe\xfd"), str)


class TestScanAgainstLocalListener(unittest.TestCase):
    """Zvedne skutečný socket na loopbacku a otestuje oba enginy."""

    @classmethod
    def setUpClass(cls):
        cls.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cls.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        cls.srv.bind(("127.0.0.1", 0))   # 0 = ať port vybere jádro
        cls.port = cls.srv.getsockname()[1]
        cls.srv.listen(8)
        cls.stop = threading.Event()

        def accept_loop():
            while not cls.stop.is_set():
                try:
                    conn, _ = cls.srv.accept()
                    conn.sendall(b"TEST-BANNER 1.0\r\n")
                    conn.close()
                except OSError:
                    return

        cls.thread = threading.Thread(target=accept_loop, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.stop.set()
        cls.srv.close()

    def _run(self, engine: str):
        # Port o 1 vyšší je s velkou pravděpodobností volný -> očekáváme RST.
        results, stats = scan_ports(
            "127.0.0.1", [self.port, self.port + 1],
            timeout=1.0, concurrency=10, engine=engine
        )
        by_port = {r.port: r for r in results}
        self.assertEqual(by_port[self.port].state, OPEN)
        self.assertIn("TEST-BANNER", by_port[self.port].banner)
        self.assertEqual(by_port[self.port + 1].state, CLOSED)
        self.assertEqual(stats.open_count, 1)
        self.assertEqual(stats.engine, engine)

    def test_asyncio_engine(self):
        self._run("asyncio")

    def test_threads_engine(self):
        self._run("threads")

    def test_callback_is_called_for_every_port(self):
        seen = []
        scan_ports("127.0.0.1", [self.port, self.port + 1],
                   timeout=0.5, concurrency=4, on_result=seen.append)
        self.assertEqual(len(seen), 2)


if __name__ == "__main__":
    unittest.main()
