"""Check this port against native Snap7 (davenardella/snap7, the revision s7-lean pins).

Builds Snap7 from source at REVISION and integration/native_snap7/ against it, then runs Snap7's client against
this port's server emulator (SERVER below, which serves the areas Snap7's client checks) and this port's s7-cli
against Snap7's server. Every check must pass. Linux and macOS.

main() builds them first (BUILDS).
"""

from __future__ import annotations

import os
import pathlib
import platform
import shlex
import socket
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
REVISION = "30f37da3114024a71ba93f7fd855c680b97a406f"
SOURCES = (
    "sys/snap_msgsock.cpp",
    "sys/snap_sysutils.cpp",
    "sys/snap_tcpsrvr.cpp",
    "sys/snap_threads.cpp",
    "core/s7_client.cpp",
    "core/s7_isotcp.cpp",
    "core/s7_partner.cpp",
    "core/s7_peer.cpp",
    "core/s7_server.cpp",
    "core/s7_text.cpp",
    "core/s7_micro_client.cpp",
    "lib/snap7_libmain.cpp",
)
# The port's server emulator (prints "PORT n", serves until stdin closes) and its s7-cli.
SERVER = [str(ROOT / "target" / "release" / "examples" / "snap7_compat_server")]
CLI = [str(ROOT / "target" / "release" / "s7-cli")]
BUILDS = (["cargo", "build", "--release", "--bins", "--examples"],)


def run(command: list[str], cwd: pathlib.Path | None = None) -> None:
    subprocess.run(command, cwd=cwd, check=True)


def build_harness() -> pathlib.Path:
    work = ROOT / ".snap7-compat"
    source = work / "snap7"
    if not (source / ".git").exists():
        run(["git", "clone", "--quiet", "https://github.com/davenardella/snap7.git", str(source)])
    run(["git", "-C", str(source), "checkout", "--quiet", REVISION])
    cxx = os.environ.get("CXX", "c++")
    objects = []
    for name in SOURCES:
        obj = work / (pathlib.Path(name).stem + ".o")
        if not obj.exists():
            run(
                [
                    cxx,
                    "-std=c++11",
                    "-O2",
                    "-pthread",
                    "-w",
                    "-I",
                    "src/sys",
                    "-I",
                    "src/core",
                    "-I",
                    "src/lib",
                    "-c",
                    f"src/{name}",
                    "-o",
                    str(obj),
                ],
                cwd=source,
            )
        objects.append(str(obj))
    here = ROOT / "integration" / "native_snap7"
    binary = work / "snap7-harness"
    run(
        [
            cxx,
            "-std=c++17",
            "-O1",
            "-pthread",
            "-I",
            str(source / "release" / "wrappers" / "c-cpp"),
            str(here / "harness.cpp"),
            str(here / "snap7_side.cpp"),
            *objects,
            "-o",
            str(binary),
        ]
    )
    return binary


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start(command: list[str]) -> tuple[subprocess.Popen[str], int]:
    process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert process.stdout is not None
    line = process.stdout.readline().split()
    if len(line) != 2 or line[0] != "PORT":
        process.kill()
        raise SystemExit(f"{shlex.join(command)} did not print PORT <n>: {line}")
    return process, int(line[1])


def stop(process: subprocess.Popen[str]) -> None:
    assert process.stdin is not None
    process.stdin.close()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()


def snap7_client_against_port(harness: pathlib.Path) -> list[tuple[str, bool, str]]:
    server, port = start(SERVER)
    try:
        output = subprocess.run([str(harness), "client", str(port)], capture_output=True, text=True, timeout=300, check=False)
    finally:
        stop(server)
    results = []
    for line in output.stdout.splitlines():
        operation, result = line.split("\t")
        results.append((f"Snap7 client: {operation.strip()}", result.startswith("OK") or result in ("STOP", "RUN"), result))
    if output.returncode != 0 or not results:
        results.append(("Snap7 client: ran", False, f"exit {output.returncode} {output.stderr.strip()}"))
    return results


def cli_against_snap7(harness: pathlib.Path) -> list[tuple[str, bool, str]]:
    port = free_port()
    server, _ = start([str(harness), "server", str(port)])
    results = []

    def cli(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [*CLI, "--host", "127.0.0.1", "--port", str(port), "--timeout-ms", "3000", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def check(label: str, args: list[str], expect: str | None = None, last_word: str | None = None) -> None:
        r = cli(*args)
        out = r.stdout.strip()
        ok = r.returncode == 0
        if ok and expect is not None:
            ok = out.lower() == expect.lower()
        if ok and last_word is not None:
            ok = out.split()[-1].split(".")[-1] == last_word if out else False
        results.append((f"s7-cli: {label}", ok, out.replace("\n", " / ")[:120] or r.stderr.strip()[:120]))

    try:
        check("read db", ["read", "db", "1", "0", "8"], "0001020304050607")
        check("write db", ["--allow-write", "write", "db", "2", "0", "0a0b0c0d"])
        check("read db back", ["read", "db", "2", "0", "4"], "0a0b0c0d")
        for area, data in (("m", "aabb"), ("q", "0102"), ("i", "0304")):
            check(f"write {area}", ["--allow-write", "write", area, "4", data])
            check(f"read {area} back", ["read", area, "4", "2"], data)
        check("read db --as u16", ["read", "db", "1", "2", "--as", "u16"], "515")
        check("write db --as i32", ["--allow-write", "write", "db", "2", "8", "--as", "i32", "-123456"])
        check("read db --as i32 back", ["read", "db", "2", "8", "--as", "i32"], "-123456")
        check("read db --as bit:1", ["read", "db", "2", "0", "--as", "bit:1"], "true")
        check("read c", ["read", "c", "0", "2"])
        check("read t", ["read", "t", "0", "2"])
        check("state", ["state"], last_word="running")
        check("clock", ["clock"])
        check("blocks list", ["blocks", "list"])
        check("blocks info", ["blocks", "info", "db", "1"])
        check("info", ["info"])
        check("cpu stop", ["--allow-write", "cpu", "stop"])
        check("state after stop", ["state"], last_word="stopped")
        check("cpu hot-start", ["--allow-write", "cpu", "hot-start"])
        check("cpu cold-start", ["--allow-write", "cpu", "cold-start"])
        check("state after start", ["state"], last_word="running")
        check("blocks delete", ["--allow-write", "blocks", "delete", "db", "3"])
    finally:
        stop(server)
    return results


def main() -> int:
    if platform.system() not in ("Linux", "Darwin"):
        print("snap7_compat.py runs on Linux and macOS only")
        return 0
    for command in BUILDS:
        run(command, cwd=ROOT)
    harness = build_harness()
    results = snap7_client_against_port(harness) + cli_against_snap7(harness)
    failures = 0
    for label, ok, detail in results:
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {label}: {detail}")
    print(f"{len(results) - failures} of {len(results)} native Snap7 checks pass")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
