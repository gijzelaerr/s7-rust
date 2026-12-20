//! Exercise every client operation against a server on 127.0.0.1:PORT and print one
//! `name value` line per result. `integration/run.py` runs the same operations with
//! python-snap7's client against python-snap7's emulator and compares the lines.

use s7::userdata::{CpuState, PlcDateTime};
use s7::{Area, BlockType, Client, ConnectOptions, ReadItem, WriteItem, hex};

fn line(name: &str, value: impl std::fmt::Display) {
    println!("{name} {value}");
}

fn main() -> Result<(), s7::Error> {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|p| p.parse().ok())
        .expect("usage: emulator_check PORT");
    let options = ConnectOptions {
        port,
        ..ConnectOptions::default()
    };
    let mut c = Client::connect_with("127.0.0.1", 0, 1, options)?;
    line("pdu", c.pdu_length());
    line("db_read", hex::encode(&c.db_read(1, 0, 16)?));
    line("big_read", hex::encode(&c.db_read(2, 0, 2000)?));
    let pattern: Vec<u8> = (0..1500u32).map(|i| (i * 7 % 251) as u8).collect();
    c.db_write(2, 100, &pattern)?;
    line("big_write", hex::encode(&c.db_read(2, 100, 1500)?));
    let items = [
        ReadItem {
            area: Area::DataBlocks,
            db_number: 1,
            start: 0,
            count: 4,
        },
        ReadItem {
            area: Area::Markers,
            db_number: 0,
            start: 0,
            count: 3,
        },
        ReadItem {
            area: Area::DataBlocks,
            db_number: 1,
            start: 10,
            count: 3,
        },
        ReadItem {
            area: Area::DataBlocks,
            db_number: 2,
            start: 0,
            count: 600,
        },
    ];
    for (i, r) in c.read_multi_vars(&items)?.into_iter().enumerate() {
        line(&format!("multi_read_{i}"), hex::encode(&r?));
    }
    let writes = [
        WriteItem {
            area: Area::DataBlocks,
            db_number: 1,
            start: 20,
            data: vec![1, 2, 3],
        },
        WriteItem {
            area: Area::Markers,
            db_number: 0,
            start: 4,
            data: vec![9, 8],
        },
    ];
    for r in c.write_multi_vars(&writes)? {
        r?;
    }
    line("multi_write_db", hex::encode(&c.db_read(1, 20, 3)?));
    line("multi_write_mk", hex::encode(&c.mb_read(4, 2)?));
    c.mb_write(0, &[0xaa])?;
    line("mb", hex::encode(&c.mb_read(0, 1)?));
    let order = c.get_order_code()?;
    line(
        "order_code",
        format!(
            "{} {}.{}.{}",
            String::from_utf8_lossy(&order.code),
            order.v1,
            order.v2,
            order.v3
        ),
    );
    let cpu = c.get_cpu_info()?;
    line(
        "cpu_module_type",
        String::from_utf8_lossy(&cpu.module_type_name),
    );
    line("cpu_serial", String::from_utf8_lossy(&cpu.serial_number));
    line("cpu_as_name", String::from_utf8_lossy(&cpu.as_name));
    let cp = c.get_cp_info()?;
    line(
        "cp",
        format!(
            "{} {} {} {}",
            cp.max_pdu_length, cp.max_connections, cp.max_mpi_rate, cp.max_bus_rate
        ),
    );
    let p = c.get_protection()?;
    line(
        "protection",
        format!(
            "{} {} {} {} {}",
            p.sch_schal, p.sch_par, p.sch_rel, p.bart_sch, p.anl_sch
        ),
    );
    line("szl_list", hex::encode(&c.read_szl_list()?));
    line("szl_0011", hex::encode(&c.read_szl_raw(0x0011, 0)?));
    let blocks = c.list_blocks()?;
    line(
        "list_blocks",
        format!(
            "{} {} {} {} {} {} {}",
            blocks.ob, blocks.fb, blocks.fc, blocks.sfb, blocks.sfc, blocks.db, blocks.sdb
        ),
    );
    line(
        "list_db",
        format!("{:?}", c.list_blocks_of_type(BlockType::DB, 100)?),
    );
    let info = c.get_block_info(BlockType::DB, 1)?;
    line(
        "block_info",
        format!("{} {} {}", info.number, info.mc7_size, info.load_size),
    );
    line("upload", hex::encode(&c.upload(1)?));
    let full = c.full_upload(BlockType::DB, 1)?;
    line("full_upload", hex::encode(&full));
    c.download(&full, Some(5))?;
    line(
        "list_db_after_download",
        format!("{:?}", c.list_blocks_of_type(BlockType::DB, 100)?),
    );
    line("db5", hex::encode(&c.db_read(5, 0, 16)?));
    let when = PlcDateTime {
        year: 2024,
        month: 2,
        day: 29,
        hour: 13,
        minute: 14,
        second: 15,
        millisecond: 160,
        weekday: 5,
    };
    c.set_plc_datetime(&when)?;
    let t = c.get_plc_datetime()?;
    line(
        "clock",
        format!(
            "{}-{}-{} {}:{}:{}",
            t.year, t.month, t.day, t.hour, t.minute, t.second
        ),
    );
    c.set_session_password("secret")?;
    c.clear_session_password()?;
    line("password", "ok");
    c.plc_stop()?;
    line(
        "state_after_stop",
        matches!(c.get_cpu_state()?, CpuState::Stopped),
    );
    c.plc_hot_start()?;
    line(
        "state_after_start",
        matches!(c.get_cpu_state()?, CpuState::Running),
    );
    c.plc_cold_start()?;
    c.compress()?;
    c.copy_ram_to_rom()?;
    line("control", "ok");
    line("force_table", c.read_force_table()?.len());
    c.force_bit(Area::Outputs, 0, 3, true)?;
    line("force_bit", hex::encode(&c.ab_read(0, 1)?));
    c.disconnect();
    Ok(())
}
