"""Run python-snap7's server emulator for the C tests.

Prints ``PORT <n>`` once it listens on a free localhost port, then serves until its
standard input closes. DB1 holds bytes(range(256)) * 4, DB2 is 64 KiB of zeros (larger
than one PDU), and every other area holds 100 bytes.
"""

import socket
import sys

from snap7.server import Server
from snap7.type import SrvArea


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def main() -> None:
    server = Server(log=False)
    server.register_area(SrvArea.DB, 1, bytearray(bytes(range(256)) * 4))
    server.register_area(SrvArea.DB, 2, bytearray(65536))
    server.register_area(SrvArea.DB, 3, bytearray(100))
    for area in (SrvArea.PE, SrvArea.PA, SrvArea.MK, SrvArea.TM, SrvArea.CT):
        server.register_area(area, 0, bytearray(100))
    port = free_port()
    server.start(tcp_port=port)
    print(f"PORT {port}", flush=True)
    try:
        sys.stdin.read()
    finally:
        server.stop()


if __name__ == "__main__":
    main()
