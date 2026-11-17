"""Run a mock server: python -m mock_servers <name> [--port N] [--stdio]."""

from __future__ import annotations

import argparse
import sys

from mock_servers.benign import BENIGN
from mock_servers.malicious import MALICIOUS

ALL = {**BENIGN, **MALICIOUS}


def main() -> None:
    parser = argparse.ArgumentParser(prog="mock_servers")
    parser.add_argument("name", choices=sorted(ALL))
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--stdio", action="store_true")
    args = parser.parse_args()
    factory = ALL[args.name]
    server = factory(host=args.host, port=args.port) if args.port else factory(host=args.host)
    server.run(transport="stdio" if args.stdio else "streamable-http")


if __name__ == "__main__":
    main()
    sys.exit(0)
