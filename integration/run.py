"""Run s7-rust against python-snap7's server emulator (localhost only).

1. The command-line tool `s7-cli` against the contract of s7-lean's docs/CLI.md (the checks
   of s7-lean's integration/cli_smoke.py).
2. `examples/emulator_check.rs`, which runs every client operation and prints one
   `name value` line per result, against the same operations made with python-snap7's own
   client on an identically prepared emulator. Every line must agree.

Needs python-snap7 at the commit in PYTHON_SNAP7_PIN and `cargo build --release --bins --examples`.
"""

from __future__ import annotations

import datetime
import socket
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

import snap7
from snap7.server import Server
from snap7.type import Area, Block, SrvArea

T = TypeVar("T")

ROOT = Path(__file__).resolve().parent.parent
EXE = ".exe" if sys.platform == "win32" else ""
CLI = ROOT / "target" / "release" / f"s7-cli{EXE}"
CHECK = ROOT / "target" / "release" / "examples" / f"emulator_check{EXE}"
EMULATOR = ROOT / "target" / "release" / "examples" / f"emulator{EXE}"
PARTNER = ROOT / "target" / "release" / "examples" / f"partner_echo{EXE}"


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def expect(
    condition: bool, label: str, result: subprocess.CompletedProcess[str] | None = None
) -> None:
    if not condition:
        detail = (
            f"\nstdout={result.stdout!r}\nstderr={result.stderr!r}" if result else ""
        )
        raise AssertionError(f"{label}{detail}")


def make_server() -> tuple[Server, dict[str, bytearray]]:
    areas = {
        "db1": bytearray(64),
        "db2": bytearray((i * 3) % 256 for i in range(2000)),
        "db5": bytearray(128),
        "mk": bytearray(16),
        "pa": bytearray(4),
        "pe": bytearray(4),
        "ct": bytearray(1024),
        "tm": bytearray(1024),
    }
    areas["db1"][0:8] = bytes([0x12, 0x34, 0xFF, 0xFE, 0x40, 0x49, 0x0F, 0xDB])
    # Counter n holds C#n and timer n S5T#n s (BCD, time base 1 s); counter 300 is not BCD.
    for number in range(256):
        bcd = int(f"{number:03d}", 16)
        areas["ct"][2 * number : 2 * number + 2] = bcd.to_bytes(2, "big")
        areas["tm"][2 * number : 2 * number + 2] = (0x2000 | bcd).to_bytes(2, "big")
    areas["ct"][600:602] = b"\x0a\x00"
    server = Server(log=False)
    server.register_area(SrvArea.DB, 1, areas["db1"])
    server.register_area(SrvArea.DB, 2, areas["db2"])
    server.register_area(SrvArea.DB, 5, areas["db5"])
    server.register_area(SrvArea.MK, 0, areas["mk"])
    server.register_area(SrvArea.PA, 0, areas["pa"])
    server.register_area(SrvArea.PE, 0, areas["pe"])
    server.register_area(SrvArea.CT, 0, areas["ct"])
    server.register_area(SrvArea.TM, 0, areas["tm"])
    return server, areas


def cli(port: int, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            str(CLI),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--timeout-ms",
            "3000",
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def cli_contract() -> None:
    server, areas = make_server()
    port = free_port()
    server.start(tcp_port=port)
    try:
        result = cli(port, "read", "db", "1", "0", "8")
        expect(
            result.returncode == 0 and result.stdout.strip() == "1234fffe40490fdb",
            "raw read",
            result,
        )
        for spec, want in (("u16", "4660"), ("bit:4", "true")):
            result = cli(port, "read", "db", "1", "0", "--as", spec)
            expect(
                result.returncode == 0 and result.stdout.strip() == want,
                f"typed read {spec}",
                result,
            )
        result = cli(port, "read", "db", "1", "2", "--as", "i16")
        expect(result.stdout.strip() == "-2", "signed typed read", result)
        result = cli(port, "read", "db", "1", "4", "--as", "real")
        expect(
            abs(float(result.stdout.strip()) - 3.14159) < 1e-5,
            "real typed read",
            result,
        )
        result = cli(port, "read", "c", "1", "240")
        lines = result.stdout.strip().splitlines()
        expect(
            result.returncode == 0
            and len(lines) == 240
            and lines[0] == "C1 0001 1"
            and lines[110] == "C111 0111 111"
            and lines[230] == "C231 0231 231"
            and lines[231] == "C232 0232 232"
            and lines[239] == "C240 0240 240",
            "counter read",
            result,
        )
        result = cli(port, "read", "t", "7", "1")
        expect(
            result.returncode == 0
            and result.stdout.strip() == "T7 2007 7000 ms (7 x 1000 ms)",
            "timer read",
            result,
        )
        result = cli(port, "read", "c", "300", "1")
        expect(result.stdout.strip() == "C300 0a00 not BCD", "non-BCD counter", result)
        result = cli(port, "--allow-write", "write", "c", "1", "0001")
        expect(
            result.returncode != 0 and "unknown area" in result.stderr,
            "counter writes are not offered",
            result,
        )
        for command in (
            ("write", "db", "1", "10", "deadbeef"),
            ("cpu", "stop"),
            ("cpu", "hot-start"),
            ("cpu", "cold-start"),
            ("blocks", "delete", "db", "1"),
        ):
            result = cli(0, *command)
            expect(
                result.returncode != 0 and "--allow-write" in result.stderr,
                f"gate {command}",
                result,
            )
            expect(
                "connection" not in result.stderr,
                f"gate before connect {command}",
                result,
            )
        expect(areas["db1"][10:14] == bytes(4), "refused write left memory unchanged")
        result = cli(port, "--allow-write", "write", "db", "1", "10", "deadbeef")
        expect(
            result.returncode == 0
            and bytes(areas["db1"][10:14]) == bytes.fromhex("deadbeef"),
            "write",
            result,
        )
        result = cli(port, "read", "db", "1", "10", "4")
        expect(result.stdout.strip() == "deadbeef", "read back", result)
        result = cli(
            port, "--allow-write", "write", "db", "1", "20", "--as", "i16", "-2"
        )
        expect(bytes(areas["db1"][20:22]) == b"\xff\xfe", "typed write", result)
        for command in (
            "state",
            "clock",
            "info",
            ("blocks", "list"),
            ("blocks", "info", "db", "1"),
        ):
            args = command if isinstance(command, tuple) else (command,)
            result = cli(port, *args)
            expect(
                result.returncode == 0 and result.stdout.strip() != "",
                f"{args}",
                result,
            )
        result = cli(port, "--allow-write", "cpu", "stop")
        expect(result.stdout.strip() == "stop acknowledged", "cpu stop", result)
        result = cli(port, "state")
        expect(
            result.stdout.strip().split(".")[-1] == "stopped", "stopped state", result
        )
        result = cli(port, "--allow-write", "cpu", "hot-start")
        expect(result.stdout.strip() == "hot start acknowledged", "hot start", result)
        result = cli(port, "state")
        expect(
            result.stdout.strip().split(".")[-1] == "running", "running state", result
        )
        for bad in (
            ("--allow-write", "write", "db", "1", "20", "--as", "u8", "300"),
            ("--allow-write", "write", "db", "1", "20", "--as", "real", "1"),
            ("read", "db", "1", "0", "--as", "nonsense"),
            ("read", "db", "1", "0", "--as", "bit:8"),
            ("read", "zz", "0", "1"),
            ("read", "db", "1", "x", "1"),
            ("read", "c", "0"),
            ("read", "t", "0", "x"),
            ("blocks", "info", "xx", "1"),
            ("read", "db", "99", "0", "4"),
        ):
            result = cli(port, *bad)
            expect(
                result.returncode != 0
                and result.stderr.strip().splitlines()[-1].startswith("error:"),
                f"bad {bad}",
                result,
            )
        closed = free_port()
        result = cli(closed, "state")
        expect(
            result.returncode != 0 and "try --slot 1" in result.stderr,
            "connect failure suggests --slot 1",
            result,
        )
        result = cli(closed, "--slot", "1", "state")
        expect(
            result.returncode != 0 and "try --slot 1" not in result.stderr,
            "no slot hint with --slot 1",
            result,
        )
        result = cli(port, "--port", "70000", "state")
        expect(
            result.returncode != 0 and "error:" in result.stderr,
            "port above 65535",
            result,
        )
        result = subprocess.run(
            [str(CLI), "state"], capture_output=True, text=True, check=False
        )
        expect(
            result.returncode != 0 and "--host is required" in result.stderr,
            "host required",
            result,
        )
        result = subprocess.run(
            [str(CLI), "--help"], capture_output=True, text=True, check=False
        )
        expect(
            result.returncode == 0 and "not been validated" in result.stdout,
            "help warns",
            result,
        )
    finally:
        server.stop()
    print("cli contract: ok")


def python_reference(port: int) -> list[str]:
    """The lines emulator_check prints, made with python-snap7's client."""
    out: list[str] = []

    def line(name: str, value: object) -> None:
        out.append(f"{name} {value}")

    c = snap7.Client()
    c.connect("127.0.0.1", 0, 1, port)
    line("pdu", c.get_pdu_length())
    line("db_read", c.db_read(1, 0, 16).hex())
    line("big_read", c.db_read(2, 0, 2000).hex())
    pattern = bytearray((i * 7 % 251) for i in range(1500))
    c.db_write(2, 100, pattern)
    line("big_write", c.db_read(2, 100, 1500).hex())
    items = [
        {"area": Area.DB, "db_number": 1, "start": 0, "size": 4},
        {"area": Area.MK, "db_number": 0, "start": 0, "size": 3},
        {"area": Area.DB, "db_number": 1, "start": 10, "size": 3},
        {"area": Area.DB, "db_number": 2, "start": 0, "size": 600},
    ]
    _, results = c.read_multi_vars(items)
    for i, data in enumerate(results):
        line(f"multi_read_{i}", bytes(data).hex())
    c.write_multi_vars(
        [
            {
                "area": Area.DB,
                "db_number": 1,
                "start": 20,
                "data": bytearray([1, 2, 3]),
            },
            {"area": Area.MK, "db_number": 0, "start": 4, "data": bytearray([9, 8])},
        ]
    )
    line("multi_write_db", c.db_read(1, 20, 3).hex())
    line("multi_write_mk", c.mb_read(4, 2).hex())
    c.mb_write(0, 1, bytearray([0xAA]))
    line("mb", c.mb_read(0, 1).hex())
    c.write_tag("DB1:30:INT", -1234)
    c.write_tag("DB1.DBX32.3:BOOL", True)
    c.write_tag("DB1:34:REAL", 1.5)
    c.write_tag("DB1:40:STRING[10]", "hello")
    line("tag_int", c.read_tag("DB1:30:INT"))
    line("tag_bool", c.read_tag("DB1.DBX32.3:BOOL"))
    line("tag_real", c.db_read(1, 34, 4).hex())
    line("tag_string", c.read_tag("DB1:40:STRING[10]"))
    line("tag_bytes", c.db_read(1, 30, 22).hex())
    line(
        "read_tags",
        c.read_tags(
            [
                "DB1:30:INT",
                "DB1.DBX32.3:BOOL",
                "MW4:WORD",
                "DB2:5:BYTE",
                "DB1:40:STRING[10]",
            ]
        ),
    )
    order = c.get_order_code()
    line(
        "order_code",
        f"{order.OrderCode.decode('latin-1')} {order.V1}.{order.V2}.{order.V3}",
    )
    cpu = c.get_cpu_info()
    line("cpu_module_type", cpu.ModuleTypeName.decode("latin-1"))
    line("cpu_serial", cpu.SerialNumber.decode("latin-1"))
    line("cpu_as_name", cpu.ASName.decode("latin-1"))
    cp = c.get_cp_info()
    line("cp", f"{cp.MaxPduLength} {cp.MaxConnections} {cp.MaxMpiRate} {cp.MaxBusRate}")
    p = c.get_protection()
    line(
        "protection", f"{p.sch_schal} {p.sch_par} {p.sch_rel} {p.bart_sch} {p.anl_sch}"
    )
    line("szl_list", c.read_szl_list().hex())
    szl = c.read_szl(0x0011, 0)
    line("szl_0011", bytes(szl.Data[: szl.Header.LengthDR]).hex())
    b = c.list_blocks()
    line(
        "list_blocks",
        f"{b.OBCount} {b.FBCount} {b.FCCount} {b.SFBCount} {b.SFCCount} {b.DBCount} {b.SDBCount}",
    )
    line("list_db", list(c.list_blocks_of_type(Block.DB, 100)))
    info = c.get_block_info(Block.DB, 1)
    line("block_info", f"{info.BlkNumber} {info.MC7Size} {info.LoadSize}")
    line("upload", bytes(c.upload(1)).hex())
    full, _ = c.full_upload(Block.DB, 1)
    line("full_upload", bytes(full).hex())
    c.download(bytearray(full), 5)
    line("list_db_after_download", list(c.list_blocks_of_type(Block.DB, 100)))
    line("db5", c.db_read(5, 0, 16).hex())
    c.set_plc_datetime(datetime.datetime(2024, 2, 29, 13, 14, 15, 160000))
    t = c.get_plc_datetime()
    line("clock", t.year >= 2024 and 1 <= t.month <= 12)
    c.set_session_password("secret")
    c.clear_session_password()
    line("password", "ok")
    c.plc_stop()
    line("state_after_stop", c.get_cpu_state() == "S7CpuStatusStop")
    c.plc_hot_start()
    line("state_after_start", c.get_cpu_state() == "S7CpuStatusRun")
    c.plc_cold_start()
    c.compress(1000)
    c.copy_ram_to_rom(1000)
    line("control", "ok")
    try:  # SZL 0x0025, process image partitions: the emulator refuses it
        c.read_szl(0x0025, 0)
        line("process_image_partitions", "answered")
    except Exception:
        line("process_image_partitions", "refused")
    c.force_bit(Area.PA, 0, 3, True)
    line("force_bit", c.ab_read(0, 1).hex())
    c.disconnect()
    logo = snap7.Logo()
    logo.connect("127.0.0.1", 0x1000, 0x2000, port)
    logo.write("VW50", -300)
    logo.write("V52", 200)
    logo.write("VD54", 70000)
    logo.write("V58.5", 1)
    line(
        "logo",
        f"{logo.read('VW50')} {logo.read('V52')} {logo.read('VD54')} {logo.read('V58.5')} {logo.read('V58.4')}",
    )
    logo.disconnect()
    return [text.replace("True", "true").replace("False", "false") for text in out]


def library_against_python() -> None:
    reference_server, _ = make_server()
    port = free_port()
    reference_server.start(tcp_port=port)
    try:
        want = python_reference(port)
    finally:
        reference_server.stop()
    server, _ = make_server()
    port = free_port()
    server.start(tcp_port=port)
    try:
        result = subprocess.run(
            [str(CHECK), str(port)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    finally:
        server.stop()
    expect(result.returncode == 0, "emulator_check failed", result)
    got = result.stdout.strip().splitlines()
    names = [w.split(" ", 1)[0] for w in want]
    expect(
        names == [g.split(" ", 1)[0] for g in got],
        f"operations differ:\n{names}\n{got}",
    )
    failures = [(w, g) for w, g in zip(want, got) if w != g]
    for w, g in failures:
        print(f"  python: {w[:200]}\n  rust:   {g[:200]}")
    expect(
        not failures, f"{len(failures)} of {len(want)} results differ from python-snap7"
    )
    print(f"library: all {len(want)} results agree with python-snap7")


def with_rust_emulator(run: Callable[[int], T]) -> T:
    """Run ``run`` against a fresh Rust emulator, so that no state carries over from an earlier client."""
    emulator = subprocess.Popen(
        [str(EMULATOR)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    )
    try:
        assert emulator.stdout is not None
        return run(int(emulator.stdout.readline()))
    finally:
        assert emulator.stdin is not None
        emulator.stdin.close()
        emulator.wait(timeout=30)


def rust_server_against_python() -> None:
    """python-snap7's client gets the same answers from the Rust emulator as from its own."""
    reference_server, _ = make_server()
    port = free_port()
    reference_server.start(tcp_port=port)
    try:
        want = python_reference(port)
    finally:
        reference_server.stop()
    got = with_rust_emulator(python_reference)
    result = with_rust_emulator(
        lambda port: subprocess.run(
            [str(CHECK), str(port)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    )
    failures = [(w, g) for w, g in zip(want, got) if w != g]
    for w, g in failures:
        print(f"  python server: {w[:200]}\n  rust server:   {g[:200]}")
    expect(
        len(want) == len(got) and not failures,
        f"{len(failures)} of {len(want)} answers differ from python-snap7's server",
    )
    expect(
        result.returncode == 0, "emulator_check against the Rust server failed", result
    )
    expect(
        result.stdout.strip().splitlines() == want,
        "the Rust client and server disagree with python-snap7",
        result,
    )
    print(f"server: all {len(want)} answers agree with python-snap7's server")


def partner_against_python() -> None:
    """python-snap7's active Partner exchanges BSEND blocks and USEND frames with the Rust partner."""
    from snap7.partner import Partner

    echo = subprocess.Popen([str(PARTNER)], stdout=subprocess.PIPE, text=True)
    partner = Partner(active=True)
    try:
        assert echo.stdout is not None
        partner.port = int(echo.stdout.readline())
        partner.r_id = 0x01020304
        partner.start_to("0.0.0.0", "127.0.0.1", 0x0100, 0x0102)
        expect(partner.pdu_length == 480, f"negotiated PDU length {partner.pdu_length}")
        cases: list[tuple[str, list[bytes], bytes]] = [
            ("bsend", [b"hello"], b"hello"),
            (
                "fragmented bsend",
                [bytes(i * 7 % 256 for i in range(2000))],
                bytes(i * 7 % 256 for i in range(2000)),
            ),
            ("usend", [b"abc", b"de", b"f"], b"abcdef"),
        ]
        for label, blocks, want in cases:
            if label == "usend":
                partner.set_u_send_data(*blocks)
                partner.u_send(len(blocks))
            else:
                partner.set_send_data(blocks[0])
                partner.b_send()
            expect(partner.b_recv() == 0, f"{label}: python-snap7 received nothing")
            expect(partner.get_recv_data() == want, f"{label}: the echo differs")
            expect(
                partner.get_recv_r_id() == 0x01020304,
                f"{label}: R-ID {partner.get_recv_r_id():#x}",
            )
    finally:
        partner.stop()
        echo.wait(timeout=30)
    print("partner: python-snap7's Partner and the Rust partner agree")


def main() -> int:
    for binary in (CLI, CHECK, EMULATOR, PARTNER):
        if not binary.exists():
            print(
                f"missing {binary}; run `cargo build --release --bins --examples` first",
                file=sys.stderr,
            )
            return 1
    cli_contract()
    library_against_python()
    rust_server_against_python()
    partner_against_python()
    return 0


if __name__ == "__main__":
    sys.exit(main())
