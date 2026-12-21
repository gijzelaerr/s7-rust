//! Typed DB access and forcing against the Rust server emulator.

use s7::server::Server;
use s7::{Area, Client, ConnectOptions};

fn start() -> (Server, Client) {
    let mut server = Server::new();
    server.register_area(Area::DataBlocks, 1, (0..=255).collect());
    server.register_area(Area::DataBlocks, 3, vec![0; 100]);
    server.register_area(Area::Inputs, 0, vec![0; 100]);
    server.register_area(Area::Outputs, 0, vec![0; 100]);
    let port = server.start("127.0.0.1:0").unwrap();
    let options = ConnectOptions {
        port,
        ..ConnectOptions::default()
    };
    let client = Client::connect_with("127.0.0.1", 0, 1, options).unwrap();
    (server, client)
}

#[test]
fn typed_db_access() {
    let (mut server, mut c) = start();
    c.db_write_bool(3, 20, 5, true).unwrap();
    c.db_write_bool(3, 20, 1, true).unwrap();
    c.db_write_bool(3, 20, 5, false).unwrap();
    assert_eq!(c.db_read_byte(3, 20).unwrap(), 0x02);
    assert!(c.db_read_bool(3, 20, 1).unwrap());
    assert!(c.db_read_bool(3, 20, 8).is_err());
    c.db_write_byte(3, 21, 0xA5).unwrap();
    c.db_write_int(3, 22, -2).unwrap();
    c.db_write_uint(3, 24, 65000).unwrap();
    c.db_write_dint(3, 26, -100000).unwrap();
    c.db_write_udint(3, 30, 4_000_000_000).unwrap();
    c.db_write_real(3, 34, 3.5).unwrap();
    c.db_write_lreal(3, 38, -2.25).unwrap();
    assert_eq!(
        c.db_read(3, 21, 25).unwrap(),
        [
            0xA5, 0xFF, 0xFE, 0xFD, 0xE8, 0xFF, 0xFE, 0x79, 0x60, 0xEE, 0x6B, 0x28, 0x00, 0x40,
            0x60, 0, 0, 0xC0, 0x02, 0, 0, 0, 0, 0, 0
        ]
    );
    assert_eq!(c.db_read_int(3, 22).unwrap(), -2);
    assert_eq!(c.db_read_word(3, 24).unwrap(), 65000);
    assert_eq!(c.db_read_dint(3, 26).unwrap(), -100000);
    assert_eq!(c.db_read_dword(3, 30).unwrap(), 4_000_000_000);
    assert_eq!(c.db_read_real(3, 34).unwrap(), 3.5);
    assert_eq!(c.db_read_lreal(3, 38).unwrap(), -2.25);
    c.db_write_string(3, 46, "hello", 20).unwrap();
    assert_eq!(c.db_read_string(3, 46).unwrap(), "hello");
    let mut want = vec![20, 5];
    want.extend_from_slice(b"hello");
    want.extend_from_slice(&[b' '; 15]);
    assert_eq!(c.db_read(3, 46, 22).unwrap(), want);
    c.db_write_wstring(3, 68, "Ωmega", 10).unwrap();
    assert_eq!(c.db_read_wstring(3, 68).unwrap(), "Ωmega");
    assert_eq!(c.db_read_uint(1, 0xFE).unwrap(), 0xFEFF);
    assert_eq!(c.db_read_udint(1, 4).unwrap(), 0x04050607);
    c.disconnect();
    server.stop();
}

#[test]
fn forcing_the_process_image() {
    let (mut server, mut c) = start();
    c.force_bit(Area::Outputs, 20, 3, true).unwrap();
    c.force_bit(Area::Outputs, 20, 0, true).unwrap();
    assert_eq!(c.read_area(Area::Outputs, 0, 20, 1).unwrap(), [0x09]);
    c.cancel_force(Area::Outputs, 20, 3).unwrap();
    assert_eq!(c.read_area(Area::Outputs, 0, 20, 1).unwrap(), [0x01]);
    c.force_bit(Area::Inputs, 20, 7, true).unwrap();
    assert_eq!(c.read_area(Area::Inputs, 0, 20, 1).unwrap(), [0x80]);
    assert!(c.force_bit(Area::DataBlocks, 0, 0, true).is_err());
    assert!(c.force_bit(Area::Outputs, 0, 8, true).is_err());
    // The emulator does not serve SZL 0x0025, like an S7-1200/1500: the refusal is an error and the
    // connection stays usable.
    assert!(c.read_process_image_partitions(None).is_err());
    assert_eq!(c.read_area(Area::Outputs, 0, 20, 1).unwrap(), [0x01]);
    c.disconnect();
    server.stop();
}

#[test]
fn process_image_partition_records() {
    use s7::szl::{ProcessImagePartition, parse_process_image_partitions};
    use s7::userdata::Szl;
    let szl = |id: u16, record_length: u16, record_count: u16, data: &[u8]| Szl {
        id,
        index: 0,
        record_length,
        record_count,
        data: data.to_vec(),
    };
    let records = [0, 0x03, 1, 0, 3, 0x0c, 61, 0xaa];
    let want = vec![
        ProcessImagePartition {
            partition: 0,
            usage: 3,
            ob: 1,
        },
        ProcessImagePartition {
            partition: 3,
            usage: 0x0c,
            ob: 61,
        },
    ];
    for id in [0x0025, 0x0125, 0x0225] {
        assert_eq!(
            parse_process_image_partitions(&szl(id, 4, 2, &records)).unwrap(),
            want
        );
    }
    assert!(
        parse_process_image_partitions(&szl(0x0025, 4, 0, &[]))
            .unwrap()
            .is_empty()
    );
    assert!(parse_process_image_partitions(&szl(0x0f25, 4, 2, &records)).is_err());
    assert!(parse_process_image_partitions(&szl(0x0024, 4, 2, &records)).is_err());
    assert!(parse_process_image_partitions(&szl(0x0025, 8, 1, &records)).is_err());
    assert!(parse_process_image_partitions(&szl(0x0025, 4, 3, &records)).is_err());
    assert!(parse_process_image_partitions(&szl(0x0025, 4, 1, &records[..3])).is_err());
}
