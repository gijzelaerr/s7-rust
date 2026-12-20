//! Decoder oracle for the s7-lean conformance corpus (`conformance/v1/decode.json`).
//!
//! Reads one request per line on standard input and prints one verdict per line, in the
//! line protocol of s7-lean's `DecodeMain.lean`: `accept FIELD...` or `reject`.

use std::io::{self, BufRead, Write};

mod oracle;

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let _ = writeln!(out, "{}", oracle::run(line.trim()));
    }
    let _ = out.flush();
}
