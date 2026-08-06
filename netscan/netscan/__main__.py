"""Umožňuje spuštění přes ``python -m netscan``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
