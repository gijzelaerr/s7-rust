# Changelog

## Unreleased

- Reading is up to 3 times as fast on an S7-1200 or S7-1500, for reads that take several requests. The client sends up
  to 8 read requests before it waits for the first reply; the new `ConnectOptions::max_parallel` changes that, and the
  PLC grants at most its own number (an S7-1215C and an S7-1512SP: 3). It asks for a PDU length of 960 instead of 480,
  which halves the requests of a long read or write on an S7-1500. Writes still go one at a time.
- Breaking: errors tell what the PLC answered. `Error::Plc { class, code }` is a refused request (0xd4 and 0x01 for
  0xD401) and `Error::ItemFailure { index, code }` a refused item, now also for a read or write of one item. Before,
  both were text in `Error::Decode(DecodeError::RemoteFailure { .. })`, which is gone.
- Breaking: `Error`, `DecodeError`, `EncodeError`, `Op`, `ConnectOptions` and `PartnerOptions` are `#[non_exhaustive]`.
  Build options with setters, `ConnectOptions::new().port(1102).auto_reconnect(true)`, instead of a struct literal,
  and end a `match` on an error with a `_` arm.
- Breaking: `Client::set_plc_system_datetime` sets this machine's local time, as python-snap7 does, not UTC. This needs
  `chrono`; without the default feature `local-time` the method and the dependency are left out.
- Breaking: the codec modules (`blocks`, `cursor`, `hex`, `optimizer`, `routing`, `s7`, `transport`, `userdata`,
  `server::model`, `server::session`) are private. What the API uses is in the crate root: `BlockCounts`, `BlockInfo`,
  `decode_pg_block_info`, `CpuState`, `PlcDateTime`, `Szl`, `Target`, `Tsap`, `remote_tsap`, `error_class_text` and
  `return_code_text`.
- The client's timeout bounds a whole reply. Before, every byte or fragment that arrived restarted it, so a PLC that
  trickled its reply could hold a call for minutes. `Partner::set_receive_timeout`
  takes `&mut self` for it.
- `dbspec::Entry::offset` gives `None` for a BOOL with a bit above 255; it cut the bit off, so `2.302` gave bit 46.
- The client reassembles a PDU that the PLC splits over several COTP data TPDUs; before, it took the first part for
  the whole PDU.
- A rack above 7, a slot above 31 or a remote TSAP that does not fit a connection request is refused; before, they
  were cut off and connected to another address.
- With `auto_reconnect`, a continuation of an upload or of a segmented USER_DATA reply is no longer sent again on the
  new connection, where it does not belong.
- `Client::iso_exchange_buffer` closes the connection after a timeout, as the other calls do.
- `Client::upload` and `read_szl_list` report a malformed reply as `Error::Decode`, not `Error::InvalidArgument`.
- `Partner::b_recv` reports a timeout in the middle of a block as `Error::Connection`: the units already received are
  acknowledged and lost.
- Server: a client's socket is released when the client leaves; before, every connection kept one open until `stop`.
  `stop` no longer hangs when a client waits for an area locked with `lock_area`.
- Breaking: `Client::read_force_table`, `szl::ForceEntry` and `szl::parse_force_table` are gone. SZL 0x0025 is not a
  force table: Siemens defines it as the assignment of process image partitions to OBs, with 4-byte records, and no
  S7 CPU reports forced bits through an SZL. `Client::read_process_image_partitions(ob)` (SZL 0x0025, or 0x0225 for
  one OB) and `szl::parse_process_image_partitions` read it as python-snap7's `read_process_image_partitions` does,
  and return the CPU's refusal as an error (S7-1200 and S7-1500 CPUs refuse it).
- Native Snap7 features: asynchronous calls (`Client::as_db_read` and the other `as_*` methods move the client
  onto a thread and return an `AsyncJob` with `is_done`, `wait_timeout` and `wait`; `Client::spawn_job` for any
  other operation; `set_as_callback`), `Client::exec_time`, and `decode_pg_block_info` (Snap7's
  `Cli_GetPgBlockInfo` layout).
- Server: Snap7's event set and queue (`set_events_callback`, `set_read_events_callback`, `pick_event`,
  `clear_events`, `Event::text`), event and log masks (`mask`, `set_mask`), `lock_area`/`unlock_area`,
  `set_rw_area_callback` and `set_max_clients`.
- Server: SZL 0x0000 lists its IDs with the SZL header and SZL 0x00A0 returns one diagnostic buffer entry, as
  native Snap7's client expects.
- Server: an uploaded block ends with Snap7's 56-byte footer, so Snap7's `Cli_GetPgBlockInfo` and `Cli_Download`
  accept it, and a downloaded block (header, MC7 code, footer) stores its MC7 code, so an upload downloads back.
  A download of plain bytes is stored as before.
- `Client::upload` returns the MC7 code the block header declares; `Client::read_szl_list` returns the SZL IDs
  without the SZL header, as python-snap7 does.
- `integration/snap7_compat.py` (in CI) runs native Snap7's client against the Rust server and `s7-cli` against
  Snap7's server.
- `Tag::to_plc4x` keeps the number of elements of a BOOL array. `DB1.DBX9.4:BOOL[6]` was written as
  `DB1.DBX9.4:BOOL`, which reads back as a single bit.

## 0.1.0 (2026-12-21)

- Typed DB access on `Client`: python-snap7's `db_read_*`/`db_write_*` (`db_read_bool` to `db_write_wstring`),
  with the STRING and WSTRING codecs in `s7::typed`.
- Codecs for S7 jobs, acknowledgements, USER_DATA, SZL, clock, block, upload and download services,
  routing TSAPs and date/time values, with a decoder oracle for the s7-lean conformance corpus.
- Blocking `Client` with python-snap7's operations, and the `s7-cli` command-line tool.
- Tag addresses in PLC4X and nodeS7 syntax, tag values (`decode_tag`/`encode_tag`), DB specification text,
  python-snap7's read optimizer, and `Client::read_tag`, `write_tag` and `read_tags`.
- LOGO! VM addresses and the `Logo` client; Partner BSEND/USEND frames and the BRCV receive loop; PPI frames,
  the PPI exchange and `PpiClient` for S7-200; PROFINET DCP Identify requests and responses.
- `server::Server`, a TCP server emulator ported from python-snap7's (read/write, setup, USER_DATA, CPU
  control, upload and download), and the `emulator` example.
- `partner::Partner`: an active or passive peer that sends and receives BSEND blocks and USEND frames over
  ISO on TCP, tested against python-snap7's `Partner`.
