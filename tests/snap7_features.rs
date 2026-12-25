//! What native Snap7 offers beyond python-snap7's synchronous calls: asynchronous jobs, the
//! execution time, offline block info, and the server's events, masks, area locks and
//! read/write callback.

use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use s7::server::{self, Event, MaskKind, Server};
use s7::{Area, BlockInfo, BlockType, Client, ConnectOptions, Error, Op, decode_pg_block_info};

fn pg_block(mc7: usize) -> Vec<u8> {
    let n = 36 + mc7 + 56;
    let mut b = vec![0u8; n];
    b[..8].copy_from_slice(&[0x70, 0x70, 0x01, 0x01, 0x05, 0x0A, 0x00, 0x07]);
    b[8..12].copy_from_slice(&(n as u32).to_be_bytes());
    b[16..22].copy_from_slice(&[1, 2, 3, 4, 0x22, 0x2D]);
    b[26] = 0x22;
    b[27] = 0x2E;
    b[29] = 20;
    b[33] = 8;
    b[35] = mc7 as u8;
    let f = n - 56;
    b[f + 20..f + 28].copy_from_slice(b"AUTHOR  ");
    b[f + 28..f + 31].copy_from_slice(b"FAM");
    b[f + 36..f + 44].copy_from_slice(b"MYDB    ");
    b
}

#[test]
fn pg_block_info() {
    let b = pg_block(4);
    assert_eq!(
        decode_pg_block_info(&b).unwrap(),
        BlockInfo {
            block_type: 0x0A,
            sub_block_type: 0x0A,
            number: 7,
            language: 5,
            flags: 1,
            mc7_size: 4,
            load_size: 96,
            local_data_size: 8,
            sbb_size: 20,
            checksum: 0,
            version: 0,
            code_date_raw: vec![1, 2, 3, 4, 0x22, 0x2D],
            interface_date_raw: vec![0, 0, 0, 0, 0x22, 0x2E],
            author: "AUTHOR".into(),
            family: "FAM".into(),
            name: "MYDB".into(),
        }
    );
    let mut longer = b.clone();
    longer.push(0);
    let mut code_into_footer = b.clone();
    code_into_footer[35] = 40;
    for bad in [&b[..35], &longer[..], &code_into_footer[..]] {
        assert!(decode_pg_block_info(bad).is_err());
    }
}

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<Event>>>);

impl Recorder {
    fn add(&self, e: &Event) {
        self.0.lock().unwrap().push(*e);
    }
    fn take(&self) -> Vec<Event> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
    fn has(&self, code: u32) -> bool {
        self.0.lock().unwrap().iter().any(|e| e.code == code)
    }
}

fn connect(port: u16) -> Client {
    let options = ConnectOptions::new().port(port);
    Client::connect_with("127.0.0.1", 0, 2, options).unwrap()
}

#[test]
fn server_events_masks_and_rw_callback() {
    let mut srv = Server::new();
    let events = Recorder::default();
    let reads = Arc::new(Mutex::new(0));
    let e = events.clone();
    srv.set_events_callback(move |ev| e.add(ev));
    let r = Arc::clone(&reads);
    srv.set_read_events_callback(move |_| *r.lock().unwrap() += 1);
    srv.register_area(Area::DataBlocks, 1, vec![0; 64]);
    srv.register_area(Area::Markers, 0, vec![0; 16]);
    let port = srv.start("127.0.0.1:0").unwrap();
    assert!(events.has(server::EVC_SERVER_STARTED));
    let mut c = connect(port);
    events.take();

    c.db_write(1, 10, &[9, 8, 7, 6]).unwrap();
    c.mb_read(2, 3).unwrap();
    let got = events.take();
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(*reads.lock().unwrap(), 1);
    let (w, rd) = (got[0], got[1]);
    assert_eq!(
        (w.code, w.param1, w.param2, w.param3, w.param4, w.sender),
        (
            server::EVC_DATA_WRITE,
            server::SRV_AREA_DB,
            1,
            10,
            4,
            0x7F00_0001
        )
    );
    assert_eq!(
        (rd.code, rd.param1, rd.param3, rd.param4),
        (server::EVC_DATA_READ, server::SRV_AREA_MK, 2, 3)
    );
    assert_eq!(rd.text(), "Read operation completed");
    assert_eq!(server::event_text(0x1234), "Event code: 0x001234");
    assert!(c.db_read(99, 0, 1).is_err());
    assert!(events.take().is_empty(), "a refused item makes no event");

    // the queue keeps what passes the log mask, the callback what passes the event mask
    srv.clear_events();
    srv.set_mask(MaskKind::Log, server::EVC_DATA_WRITE);
    srv.set_mask(MaskKind::Event, server::EVC_DATA_READ);
    c.db_write(1, 0, &[1]).unwrap();
    c.db_read(1, 0, 1).unwrap();
    let got = events.take();
    assert!(
        got.len() == 1 && got[0].code == server::EVC_DATA_READ,
        "{got:?}"
    );
    assert_eq!(
        srv.pick_event().map(|e| e.code),
        Some(server::EVC_DATA_WRITE)
    );
    assert!(srv.pick_event().is_none());
    assert_eq!(srv.mask(MaskKind::Log), server::EVC_DATA_WRITE);
    srv.set_mask(MaskKind::Log, 0xFFFF_FFFF);
    srv.set_mask(MaskKind::Event, 0xFFFF_FFFF);

    // the rw callback serves areas that are not registered
    let written = Arc::new(Mutex::new(Vec::new()));
    let wr = Arc::clone(&written);
    srv.set_rw_area_callback(move |_, a, data| {
        if a.area != 0x84 || a.index != 9 {
            return false;
        }
        if a.write {
            *wr.lock().unwrap() = data.to_vec();
        } else {
            for (i, b) in data.iter_mut().enumerate() {
                *b = (a.start + i) as u8;
            }
        }
        true
    });
    assert_eq!(c.db_read(9, 100, 3).unwrap(), vec![100, 101, 102]);
    c.db_write(9, 0, &[5, 6]).unwrap();
    assert_eq!(*written.lock().unwrap(), vec![5, 6]);
    assert!(c.db_read(1, 0, 1).is_err(), "refused by the callback");
    srv.clear_rw_area_callback();
    assert_eq!(c.db_read(1, 10, 1).unwrap(), vec![9]);

    // a client beyond the limit is refused
    assert!(!srv.set_max_clients(0));
    assert!(srv.set_max_clients(1));
    let options = ConnectOptions::new()
        .port(port)
        .receive_timeout(Duration::from_secs(1));
    assert!(Client::connect_with("127.0.0.1", 0, 2, options).is_err());
    assert!(events.has(server::EVC_CLIENT_NO_ROOM));
    drop(c);
    srv.stop();
    assert!(events.has(server::EVC_CLIENT_DISCONNECTED));
    assert!(events.has(server::EVC_SERVER_STOPPED));

    // a port in use cannot be listened on
    let mut other = Server::new();
    let e = events.clone();
    other.set_events_callback(move |ev| e.add(ev));
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = busy.local_addr().unwrap().to_string();
    assert!(other.start(&address).is_err());
    assert!(events.has(server::EVC_LISTENER_CANNOT_START));
    drop(TcpStream::connect(&address));
}

#[test]
fn async_jobs_exec_time_and_area_locks() {
    let mut srv = Server::new();
    srv.register_area(Area::DataBlocks, 1, vec![0; 64]);
    srv.register_area(Area::Markers, 0, vec![0; 16]);
    let port = srv.start("127.0.0.1:0").unwrap();
    let mut c = connect(port);
    assert_eq!(c.exec_time(), Duration::ZERO);
    let ops = Arc::new(Mutex::new(Vec::new()));
    let o = Arc::clone(&ops);
    c.set_as_callback(move |op, err| o.lock().unwrap().push((op, err.is_some())));

    let (c, r) = c.as_db_write(1, 10, vec![1, 2, 3, 4]).wait();
    r.unwrap();
    let mut job = c.as_db_read(1, 10, 4);
    assert_eq!(job.op(), Op::ReadArea);
    assert!(job.wait_timeout(Duration::from_secs(5)));
    assert!(job.is_done());
    let (c, r) = job.wait();
    assert_eq!(r.unwrap(), vec![1, 2, 3, 4]);
    let (c, r) = c.as_db_read(99, 0, 1).wait();
    assert!(
        matches!(
            r,
            Err(Error::ItemFailure {
                index: 0,
                code: 0x0a
            })
        ),
        "{r:?}"
    );
    assert_eq!(
        *ops.lock().unwrap(),
        vec![
            (Op::WriteArea, false),
            (Op::ReadArea, false),
            (Op::ReadArea, true)
        ]
    );
    assert_eq!(Op::DbFill.code(), 28);

    // a locked area holds off the job until it is unlocked
    assert!(!srv.lock_area(Area::DataBlocks, 7));
    assert!(srv.lock_area(Area::DataBlocks, 1));
    let mut job = c.as_db_read(1, 10, 4);
    assert!(
        !job.wait_timeout(Duration::from_millis(150)),
        "job did not wait for the lock"
    );
    assert!(!job.is_done());
    assert!(srv.write_area(Area::DataBlocks, 1, 10, &[7, 7, 7, 7]));
    assert!(srv.unlock_area(Area::DataBlocks, 1));
    assert!(!srv.unlock_area(Area::DataBlocks, 1));
    let (c, r) = job.wait();
    assert_eq!(r.unwrap(), vec![7, 7, 7, 7]);
    assert!(
        c.exec_time() >= Duration::from_millis(100),
        "{:?}",
        c.exec_time()
    );

    // the other jobs
    let (c, r) = c.as_db_get(1, 0).wait();
    assert_eq!(r.unwrap().len(), 64);
    let (c, r) = c.as_db_fill(1, 0x5A, 0).wait();
    r.unwrap();
    let (c, r) = c.as_full_upload(BlockType::DB, 1).wait();
    let info = decode_pg_block_info(&r.unwrap()).unwrap();
    assert_eq!((info.number, info.mc7_size), (1, 64));
    let (c, r) = c.as_read_szl_list().wait();
    assert!(!r.unwrap().is_empty());
    let (c, r) = c.as_mb_write(4, vec![9, 8]).wait();
    r.unwrap();
    let (c, r) = c.as_mb_read(4, 2).wait();
    assert_eq!(r.unwrap(), vec![9, 8]);
    let (c, r) = c.as_compress().wait();
    r.unwrap();
    let (mut c, r) = c.as_copy_ram_to_rom().wait();
    r.unwrap();
    c.clear_as_callback();
    c.db_read(1, 0, 1).unwrap();
}
