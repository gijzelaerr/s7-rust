# s7-rust

[![CI](https://github.com/gijzelaerr/s7-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/gijzelaerr/s7-rust/actions/workflows/ci.yml)

An unofficial Rust implementation of the classic Siemens S7 protocol (S7-300/400, and PUT/GET access on
S7-1200/1500), ported from [python-snap7](https://github.com/gijzelaerr/python-snap7). It is pure Rust; the only
dependency is `chrono`, for this machine's local time in `Client::set_plc_system_datetime`, and
`default-features = false` leaves both out:

- reads and writes data blocks, inputs, outputs, markers, counters and timers, split over as many requests as
  the negotiated PDU needs, and several items per request
- lists, uploads, downloads and deletes blocks, reads SZLs, CPU, CP, order code and protection information,
  the diagnostic buffer and the process image partitions (SZL 0x0025)
- sets and reads the clock, starts and stops the CPU, sets the session password, and connects through
  S7 routing
- reads and writes typed DB values (`db_read_int`, `db_write_real`, `db_read_string` and the rest of
  python-snap7's `db_read_*`/`db_write_*`)
- reads and writes typed tags in PLC4X (`DB1.DBX0.0:BOOL`, `DB1:10:REAL[5]`) and nodeS7 (`DB1,I4`) syntax,
  and batches several tags with python-snap7's read optimizer
- talks to LOGO! 0BA7/0BA8 VM addresses (`VW20`, `V10.3`), to S7-200 controllers over PPI on any serial
  port, exchanges BSEND/BRCV and USEND/URCV data with a peer as an active or passive `Partner`, and
  encodes and reads PROFINET DCP discovery frames
- runs a server emulator (`s7::server::Server`) with python-snap7's behaviour, for tests without a PLC
- has native Snap7's extras: asynchronous calls (`client.as_db_read(1, 0, 4)` returns a job to `wait` on),
  `Client::exec_time`, offline block parsing (`decode_pg_block_info`), and server events, masks,
  area locks, a read/write area callback and a client limit

Every codec is checked against the [s7-lean](https://github.com/gijzelaerr/s7-lean) conformance corpus, and
the client and server emulator against python-snap7's.

> [!WARNING]
> This is an unofficial implementation, not a Siemens product. It has been tested against the python-snap7
> emulator and, for reads only, against real S7-1200 and S7-1500 CPUs with PUT/GET enabled. Use it only with
> an isolated, non-safety-critical controller.

## Install

The crate is not on crates.io yet. Until it is, depend on the repository:

```toml
[dependencies]
s7-rust = { git = "https://github.com/gijzelaerr/s7-rust" }
```

The crate is imported as `s7`.

## Quick start

```rust
use s7::Client;

fn main() -> Result<(), s7::Error> {
    // rack 0, slot 1 for an S7-1200/1500; slot 2 for an S7-300/400
    let mut client = Client::connect("192.168.0.10", 0, 1)?;
    let data = client.db_read(1, 0, 4)?;
    client.db_write(1, 0, &[1, 2, 3, 4])?;
    println!("{data:02x?} {:?}", client.get_cpu_state()?);
    let speed = client.read_tag("DB1:2:INT")?; // [Value::Int(..)]
    client.write_tag("DB1.DBX0.0:BOOL", &[s7::Value::Bool(true)])?;
    println!("{speed:?}");
    Ok(())
}
```

Options are set by name, and errors carry the code of the PLC:

```rust
use std::time::Duration;
use s7::{Client, ConnectOptions, Error};

fn main() -> Result<(), Error> {
    let options = ConnectOptions::new().receive_timeout(Duration::from_secs(2)).auto_reconnect(true);
    let mut client = Client::connect_with("192.168.0.10", 0, 1, options)?;
    match client.db_read(1, 0, 4) {
        Ok(data) => println!("{data:02x?}"),
        Err(Error::ItemFailure { code: 0x0a, .. }) => println!("there is no DB 1"),
        Err(Error::Plc { class, code }) => println!("refused: {class:#04x} {code:#04x}"),
        Err(e) => return Err(e),
    }
    Ok(())
}
```

## Documentation

- API documentation: `cargo doc --open` in a checkout
- [Examples](examples)
- `cargo install --git https://github.com/gijzelaerr/s7-rust` installs `s7-cli`, the command-line tool of s7-lean's
  [command-line contract](https://github.com/gijzelaerr/s7-lean/blob/main/docs/CLI.md)

## Testing

```console
cargo test
cargo build --release --bins --examples
git clone https://github.com/gijzelaerr/s7-lean .corpus && git -C .corpus checkout "$(cat CORPUS_PIN)"
python .corpus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" target/release/s7-decode-oracle
python -m pip install "python-snap7 @ git+https://github.com/gijzelaerr/python-snap7@$(cat PYTHON_SNAP7_PIN)"
python integration/run.py
python integration/snap7_compat.py   # Linux/macOS: native Snap7's client vs the Rust server, s7-cli vs Snap7's server
```

`integration/snap7_compat.py` clones [Snap7](https://github.com/davenardella/snap7) at a pinned revision and builds
it with the harness in `integration/native_snap7/` (needs git and a C++ compiler); every check must pass.

`integration/stress.py` puts the client behind a proxy that delays, drops, repeats and damages the replies of the
python-snap7 emulator, and checks that it never hangs, crashes or returns data of the wrong size, and that it recovers
(CI runs it once a week, not on pull requests):

```console
cargo build --example stress
python integration/stress.py -- target/debug/examples/stress
```

## Releasing

Set the version in `Cargo.toml`, rename the `Unreleased` section of `CHANGELOG.md` to it, and publish a GitHub
release for the tag `vX.Y.Z`. The `Release` workflow checks that the tag matches the crate version, runs the
tests and publishes the crate to crates.io. It runs in the `crates-io` environment and needs the secret
`CARGO_REGISTRY_TOKEN`, a crates.io API token with the publish-new and publish-update scopes.

## Feedback

Tried it on a real PLC? [Tell us how it went](https://github.com/gijzelaerr/s7-rust/issues/new?template=plc-report.yml),
also when everything worked: it shows which CPUs and firmware versions the library works with. For anything that
fails, open a [bug report](https://github.com/gijzelaerr/s7-rust/issues/new?template=bug.yml).

## Related projects

This project is one of a family of open-source Siemens S7 libraries and tools:

**Classic S7 (S7-300/400, and PUT/GET on S7-1200/1500)**

- [python-snap7](https://github.com/gijzelaerr/python-snap7): Python client, server emulator and tools (`pip install python-snap7`).
- [s7-lean](https://github.com/gijzelaerr/s7-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7-c](https://github.com/gijzelaerr/s7-c): C11 client, server and tools with a header-only C++17 wrapper.
- [s7-go](https://github.com/gijzelaerr/s7-go): Go client, server and tools.
- [s7-java](https://github.com/gijzelaerr/s7-java): Java client, server and tools.
- [s7-dotnet](https://github.com/gijzelaerr/s7-dotnet): C# client, server and tools for .NET.
- [s7-node](https://github.com/gijzelaerr/s7-node): TypeScript client, server and tools for Node.js.

**S7CommPlus (S7-1200/1500)**

- [s7commplus-python](https://github.com/gijzelaerr/s7commplus-python): Python client and server emulator (`pip install s7commplus`); the behavioural reference for the other implementations.
- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7commplus-c](https://github.com/gijzelaerr/s7commplus-c): C11 client with a header-only C++17 wrapper.
- [s7commplus-go](https://github.com/gijzelaerr/s7commplus-go): Go client.
- [s7commplus-rust](https://github.com/gijzelaerr/s7commplus-rust): Rust client.
- [s7commplus-java](https://github.com/gijzelaerr/s7commplus-java): Java client.
- [s7commplus-dotnet](https://github.com/gijzelaerr/s7commplus-dotnet): C# client for .NET.
- [s7commplus-node](https://github.com/gijzelaerr/s7commplus-node): TypeScript client for Node.js.

**Applications, research and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus-python.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.
- [s7commplus-research](https://github.com/gijzelaerr/s7commplus-research): Research behind the V1 SessionKey implementation of s7commplus-python.

## License

MIT; see [LICENSE](LICENSE).
