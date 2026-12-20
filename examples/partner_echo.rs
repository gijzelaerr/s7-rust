//! A passive partner that sends every BSEND block it receives back to its sender, and
//! the concatenated blocks of every USEND frame. It prints its port, accepts one active
//! partner and runs until the connection closes; `integration/run.py` drives it with
//! python-snap7's `Partner`.

use std::io::Write;
use std::net::TcpListener;

use s7::partner::{Partner, PartnerOptions, Received};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    println!("{}", listener.local_addr()?.port());
    std::io::stdout().flush()?;
    let mut partner = Partner::accept(&listener, PartnerOptions::default())?;
    loop {
        let reply = match partner.b_recv() {
            Ok(Received::Block { r_id, data }) => (r_id, data),
            Ok(Received::Usend { r_id, items }) => (r_id, items.concat()),
            Err(s7::Error::Timeout) => continue,
            Err(_) => return Ok(()),
        };
        partner.set_r_id(reply.0);
        partner.b_send(&reply.1)?;
    }
}
