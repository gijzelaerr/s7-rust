use s7::server::{CpuStatus, Server};
use s7::{Area, Client, ConnectOptions};

fn connect(port: u16) -> Client {
    let options = ConnectOptions {
        port,
        ..ConnectOptions::default()
    };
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
    assert!(
        Client::connect_with(
            "127.0.0.1",
            0,
            1,
            ConnectOptions {
                port,
                ..ConnectOptions::default()
            }
        )
        .is_err()
    );
}
