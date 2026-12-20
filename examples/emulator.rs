//! The server emulator with the areas `integration/run.py` uses: prints the port it listens on
//! and runs until standard input closes.

use std::io::Read;

use s7::Area;
use s7::server::Server;

fn main() -> std::io::Result<()> {
    let mut db1 = vec![0u8; 64];
    db1[..8].copy_from_slice(&[0x12, 0x34, 0xff, 0xfe, 0x40, 0x49, 0x0f, 0xdb]);
    let db2: Vec<u8> = (0..2000u32).map(|i| (i * 3 % 256) as u8).collect();
    // Counter n holds C#n and timer n S5T#n s (BCD, time base 1 s); counter 300 is not BCD.
    let mut ct = vec![0u8; 1024];
    let mut tm = vec![0u8; 1024];
    for n in 0..256usize {
        let bcd = u16::from_str_radix(&format!("{n:03}"), 16).unwrap_or(0);
        ct[2 * n..2 * n + 2].copy_from_slice(&bcd.to_be_bytes());
        tm[2 * n..2 * n + 2].copy_from_slice(&(0x2000 | bcd).to_be_bytes());
    }
    ct[600..602].copy_from_slice(&[0x0a, 0x00]);
    let mut server = Server::new();
    server.register_area(Area::DataBlocks, 1, db1);
    server.register_area(Area::DataBlocks, 2, db2);
    server.register_area(Area::DataBlocks, 5, vec![0; 128]);
    server.register_area(Area::Markers, 0, vec![0; 16]);
    server.register_area(Area::Outputs, 0, vec![0; 4]);
    server.register_area(Area::Inputs, 0, vec![0; 4]);
    server.register_area(Area::Counters, 0, ct);
    server.register_area(Area::Timers, 0, tm);
    let port = server.start("127.0.0.1:0")?;
    println!("{port}");
    let mut sink = Vec::new();
    std::io::stdin().read_to_end(&mut sink)?;
    server.stop();
    Ok(())
}
