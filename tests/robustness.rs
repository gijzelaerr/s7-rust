//! Behaviour on slow, split and dropped connections.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use s7::server::Server;
use s7::{Area, Client, ConnectOptions, Error};

fn options(port: u16) -> ConnectOptions {
    ConnectOptions::new()
        .port(port)
        .receive_timeout(Duration::from_millis(500))
}

fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    let mut payload = vec![0; usize::from(u16::from_be_bytes([header[2], header[3]])) - 4];
    stream.read_exact(&mut payload).unwrap();
    payload
}

fn frame(cotp: &[u8]) -> Vec<u8> {
    let mut out = vec![3, 0];
    out.extend(((cotp.len() + 4) as u16).to_be_bytes());
    out.extend(cotp);
    out
}

/// Accept one client and answer its connection request and setup communication.
fn handshake(listener: &TcpListener) -> TcpStream {
    let (mut s, _) = listener.accept().unwrap();
    read_frame(&mut s);
    s.write_all(&frame(&[6, 0xd0, 0, 1, 0, 1, 0])).unwrap();
    let setup = read_frame(&mut s);
    let mut reply = vec![2, 0xf0, 0x80, 0x32, 3, 0, 0, setup[7], setup[8]];
    reply.extend([0, 8, 0, 0, 0, 0, 0xf0, 0, 0, 1, 0, 1, 0, 240]);
    s.write_all(&frame(&reply)).unwrap();
    s
}

#[test]
fn a_reply_split_over_two_tpdus_is_reassembled() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let plc = thread::spawn(move || {
        let mut s = handshake(&listener);
        let request = read_frame(&mut s);
        let mut pdu = vec![0x32, 3, 0, 0, request[7], request[8], 0, 2, 0, 8, 0, 0];
        pdu.extend([4, 1, 0xff, 4, 0, 32, 1, 2, 3, 4]);
        let (first, last) = pdu.split_at(15);
        s.write_all(&frame(&[&[2, 0xf0, 0x00], first].concat()))
            .unwrap();
        s.write_all(&frame(&[&[2, 0xf0, 0x80], last].concat()))
            .unwrap();
        s
    });
    let mut client = Client::connect_with("127.0.0.1", 0, 1, options(port)).unwrap();
    assert_eq!(client.db_read(1, 0, 4).unwrap(), [1, 2, 3, 4]);
    drop(plc.join().unwrap());
}

#[test]
fn a_raw_exchange_that_times_out_closes_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let plc = thread::spawn(move || handshake(&listener));
    let mut client = Client::connect_with("127.0.0.1", 0, 1, options(port)).unwrap();
    let stream = plc.join().unwrap();
    assert!(matches!(
        client.iso_exchange_buffer(&[0x32, 1, 0, 0, 0, 9, 0, 0, 0, 0]),
        Err(Error::Timeout)
    ));
    assert!(!client.is_connected());
    drop(stream);
}

#[test]
fn a_rack_or_slot_out_of_range_is_refused() {
    for (rack, slot) in [(8, 0), (0, 32)] {
        assert!(matches!(
            Client::connect("127.0.0.1", rack, slot),
            Err(Error::InvalidArgument(_))
        ));
    }
}

#[test]
fn the_server_closes_a_connection_it_ends() {
    let mut server = Server::new();
    let port = server.start("127.0.0.1:0").unwrap();
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&[9, 9, 9, 9]).unwrap(); // not TPKT: the server drops the client
    assert_eq!(s.read(&mut [0; 1]).unwrap(), 0);
    server.stop();
}

#[test]
fn stop_does_not_wait_for_a_locked_area() {
    let mut server = Server::new();
    server.register_area(Area::DataBlocks, 1, vec![0; 4]);
    let port = server.start("127.0.0.1:0").unwrap();
    let client = Client::connect_with("127.0.0.1", 0, 1, ConnectOptions::new().port(port)).unwrap();
    assert!(server.lock_area(Area::DataBlocks, 1));
    let job = client.as_db_write(1, 0, vec![1]);
    thread::sleep(Duration::from_millis(200)); // let the request reach the lock
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        server.stop();
        sender.send(server.area(Area::DataBlocks, 1)).unwrap();
    });
    let area = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("stop hangs");
    assert_eq!(area.unwrap(), [0; 4]);
    assert!(job.wait().1.is_err());
}

#[test]
fn a_reply_that_trickles_in_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let plc = thread::spawn(move || {
        let mut s = handshake(&listener);
        read_frame(&mut s);
        // Empty data TPDUs that never end the reply, each within the timeout.
        while s.write_all(&frame(&[2, 0xf0, 0x00])).is_ok() {
            thread::sleep(Duration::from_millis(100));
        }
    });
    let mut client = Client::connect_with("127.0.0.1", 0, 1, options(port)).unwrap();
    let start = std::time::Instant::now();
    assert!(matches!(client.db_read(1, 0, 4), Err(Error::Connection(_))));
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(!client.is_connected());
    plc.join().unwrap(); // ends once the client has closed its socket
}

#[test]
fn a_specification_with_an_impossible_bit_has_no_offset() {
    let entries = s7::dbspec::parse_specification("2.7 a BOOL\n2.302 b BOOL\n");
    assert_eq!(entries[0].offset(), Some((2, Some(7))));
    assert_eq!(entries[1].offset(), None);
}

/// A PLC that grants `jobs` parallel jobs and a 240-byte PDU. It answers `total` reads, but only once as many as it
/// takes are waiting, the last one first, and refuses the byte at `refuse`. Returns the most that were waiting.
fn parallel_plc(listener: &TcpListener, jobs: usize, total: usize, refuse: Option<usize>) -> usize {
    let (mut s, _) = listener.accept().unwrap();
    read_frame(&mut s);
    s.write_all(&frame(&[6, 0xd0, 0, 1, 0, 1, 0])).unwrap();
    let setup = read_frame(&mut s);
    let mut reply = vec![2, 0xf0, 0x80, 0x32, 3, 0, 0, setup[7], setup[8]];
    let amq = jobs as u8;
    reply.extend([0, 8, 0, 0, 0, 0, 0xf0, 0, 0, amq, 0, amq, 0, 240]);
    s.write_all(&frame(&reply)).unwrap();
    let (mut most, mut answered) = (0, 0);
    while answered < total {
        let waiting: Vec<_> = (0..jobs.min(total - answered))
            .map(|_| read_frame(&mut s))
            .collect();
        most = most.max(waiting.len());
        for request in waiting.iter().rev() {
            let size = u16::from_be_bytes([request[19], request[20]]);
            let start = u32::from_be_bytes([0, request[24], request[25], request[26]]) as usize / 8;
            let end = start + usize::from(size);
            let mut data = vec![0xff, 4];
            data.extend((size * 8).to_be_bytes());
            data.extend((start..end).map(|i| (i * 7) as u8));
            if refuse.is_some_and(|byte| (start..end).contains(&byte)) {
                data = vec![5, 0, 0, 0];
            }
            let mut reply = vec![2, 0xf0, 0x80, 0x32, 3, 0, 0, request[7], request[8], 0, 2];
            reply.extend((data.len() as u16).to_be_bytes());
            reply.extend([0, 0, 4, 1]);
            reply.extend(data);
            s.write_all(&frame(&reply)).unwrap();
            answered += 1;
        }
    }
    most
}

#[test]
fn a_read_keeps_several_requests_on_their_way() {
    let want: Vec<u8> = (0..2220).map(|i| (i * 7) as u8).collect(); // ten requests of 222 bytes
    for jobs in [1, 3, 8] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let plc = thread::spawn(move || parallel_plc(&listener, jobs, 10, None));
        let mut client = Client::connect_with("127.0.0.1", 0, 1, options(port)).unwrap();
        assert_eq!(client.db_read(1, 0, want.len()).unwrap(), want);
        assert_eq!(plc.join().unwrap(), jobs);
    }
}

#[test]
fn a_read_refused_in_the_middle_keeps_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let plc = thread::spawn(move || parallel_plc(&listener, 4, 8, Some(300)));
    let mut client = Client::connect_with("127.0.0.1", 0, 1, options(port)).unwrap();
    assert!(matches!(
        client.db_read(1, 0, 4 * 222),
        Err(Error::ItemFailure { .. })
    ));
    assert_eq!(client.db_read(1, 444, 4 * 222).unwrap()[0], (444 * 7) as u8);
    plc.join().unwrap();
}
