//! The server emulator for `integration/snap7_compat.py`: prints `PORT n` and serves on 127.0.0.1 until standard
//! input closes, with the areas the native Snap7 client checks.

use std::io::Read;

use s7::Area;
use s7::server::Server;

fn main() -> std::io::Result<()> {
    let mut server = Server::new();
    server.register_area(Area::DataBlocks, 1, (0..2048u32).map(|i| i as u8).collect());
    server.register_area(Area::DataBlocks, 2, vec![0; 64]);
    server.register_area(Area::DataBlocks, 3, vec![0; 16]);
    server.register_area(Area::Inputs, 0, vec![0; 64]);
    server.register_area(Area::Outputs, 0, vec![0; 64]);
    server.register_area(Area::Markers, 0, vec![0; 256]);
    server.register_area(Area::Timers, 0, vec![0; 128]);
    server.register_area(Area::Counters, 0, vec![0; 128]);
    let port = server.start("127.0.0.1:0")?;
    println!("PORT {port}");
    let mut sink = Vec::new();
    std::io::stdin().read_to_end(&mut sink)?;
    server.stop();
    Ok(())
}
