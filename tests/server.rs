use s7::server::{CpuStatus, Server};
use s7::{Area, Client, ConnectOptions, Error};

fn connect(port: u16) -> Client {
    let options = ConnectOptions::new().port(port);
    Client::connect_with("127.0.0.1", 0, 1, options).unwrap()
}

#[test]
fn reads_writes_and_control() {
    let mut server = Server::new();
    server.register_area(Area::DataBlocks, 1, vec![0; 64]);
    server.register_read_only_area(Area::DataBlocks, 2, vec![7; 8]);
    assert_eq!(server.cpu_status(), CpuStatus::Stop);
    let port = server.start("127.0.0.1:0").unwrap();
    assert!(server.is_running());
    assert_eq!(server.cpu_status(), CpuStatus::Run);

    let mut client = connect(port);
    client.db_write(1, 4, &[1, 2, 3]).unwrap();
    assert_eq!(client.db_read(1, 3, 5).unwrap(), vec![0, 1, 2, 3, 0]);
    assert_eq!(server.area(Area::DataBlocks, 1).unwrap()[4..7], [1, 2, 3]);
    assert!(server.write_area(Area::DataBlocks, 1, 0, &[9]));
    assert_eq!(client.db_read(1, 0, 1).unwrap(), vec![9]);
    assert_eq!(client.db_read(2, 0, 2).unwrap(), vec![7, 7]);
    assert!(client.db_write(2, 0, &[1]).is_err());
    assert!(client.db_read(1, 60, 8).is_err());
    assert!(client.db_read(3, 0, 1).is_err());
    assert_eq!(server.client_count(), 1);

    client.plc_stop().unwrap();
    assert_eq!(server.cpu_status(), CpuStatus::Stop);
    client.plc_hot_start().unwrap();
    assert_eq!(server.cpu_status(), CpuStatus::Run);
    client.disconnect();

    assert!(server.unregister_area(Area::DataBlocks, 2));
    assert!(server.area(Area::DataBlocks, 2).is_none());
    server.stop();
    assert!(!server.is_running());
    assert!(Client::connect_with("127.0.0.1", 0, 1, ConnectOptions::new().port(port)).is_err());
}

#[test]
fn snap7_szl_list_diagnostic_buffer_and_block_round_trip() {
    let mut server = Server::new();
    server.register_area(Area::DataBlocks, 1, (0..100u8).collect());
    server.register_area(Area::DataBlocks, 2, vec![0; 100]);
    let port = server.start("127.0.0.1:0").unwrap();
    let mut client = connect(port);

    let ids = client.read_szl_list().unwrap();
    assert_eq!(ids.len(), 14);
    assert!(ids.chunks(2).any(|id| id == [0x00, 0xa0]));
    let diagnostic = client.read_szl_raw(0x00a0, 0).unwrap();
    assert_eq!(diagnostic[..6], [0, 20, 0, 1, 0x43, 0x02]);

    // Snap7's block layout: 36-byte header, the MC7 code, a 56-byte footer.
    let full = client.full_upload(s7::BlockType::DB, 1).unwrap();
    assert_eq!(full.len(), 36 + 100 + 56);
    assert_eq!(full[36..136], (0..100u8).collect::<Vec<_>>()[..]);
    assert_eq!(client.upload(1).unwrap(), (0..100u8).collect::<Vec<_>>());

    // The uploaded block downloads back into a DB of its MC7 size.
    client.download(&full, Some(2)).unwrap();
    assert_eq!(
        client.db_read(2, 0, 100).unwrap(),
        (0..100u8).collect::<Vec<_>>()
    );
    client.disconnect();
    server.stop();
}

#[test]
fn refusals_carry_the_code_of_the_plc() {
    let mut server = Server::new();
    server.register_area(Area::DataBlocks, 1, vec![0; 4]);
    let mut client = connect(server.start("127.0.0.1:0").unwrap());
    let missing = client.db_read(9, 0, 1).unwrap_err();
    assert!(
        matches!(
            missing,
            Error::ItemFailure {
                index: 0,
                code: 0x0a
            }
        ),
        "{missing:?}"
    );
    assert!(!missing.is_connection_lost());
    assert_eq!(
        missing.to_string(),
        "item 0 failed: object does not exist (0x0a)"
    );
    let missing = client.db_write(9, 0, &[1]).unwrap_err();
    assert!(
        matches!(missing, Error::ItemFailure { code: 0x0a, .. }),
        "{missing:?}"
    );
    let refused = client.upload(9).unwrap_err();
    assert!(matches!(refused, Error::Plc { .. }), "{refused:?}");
    assert_eq!(client.db_read(1, 0, 1).unwrap(), [0]);
    let error = Error::Plc {
        class: 0xd4,
        code: 0x01,
    };
    assert_eq!(
        error.to_string(),
        "the PLC refused the request: PLC error (0xd401)"
    );
}
