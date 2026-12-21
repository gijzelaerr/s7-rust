# Changelog

## Unreleased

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
