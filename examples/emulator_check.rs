//! Exercise every client operation against a server on 127.0.0.1:PORT and print one
//! `name value` line per result. `integration/run.py` runs the same operations with
//! python-snap7's client against python-snap7's emulator and compares the lines.

use s7::logo::Logo;
use s7::userdata::{CpuState, PlcDateTime};
use s7::{Area, BlockType, Client, ConnectOptions, ReadItem, Value, WriteItem, hex};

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
    let mut c = Client::connect_with("127.0.0.1", 0, 1, options.clone())?;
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
    c.write_tag("DB1:30:INT", &[Value::Int(-1234)])?;
    c.write_tag("DB1.DBX32.3:BOOL", &[Value::Bool(true)])?;
    c.write_tag("DB1:34:REAL", &[Value::real(1.5)])?;
    c.write_tag(
        "DB1:40:STRING[10]",
        &[Value::latin1("hello").unwrap_or(Value::Chars(Vec::new()))],
    )?;
    line("tag_int", show(&c.read_tag("DB1:30:INT")?));
    line("tag_bool", show(&c.read_tag("DB1.DBX32.3:BOOL")?));
    line("tag_real", hex::encode(&c.db_read(1, 34, 4)?));
    line("tag_string", show(&c.read_tag("DB1:40:STRING[10]")?));
    line("tag_bytes", hex::encode(&c.db_read(1, 30, 22)?));
    let values = c.read_tags(&[
        "DB1:30:INT",
        "DB1.DBX32.3:BOOL",
        "MW4:WORD",
        "DB2:5:BYTE",
        "DB1:40:STRING[10]",
    ])?;
    line(
        "read_tags",
        format!(
            "[{}]",
            values
                .iter()
                .map(|v| show_item(v))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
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
    // The emulator answers with its own clock, so only check that the reply is a date.
    line("clock", t.year >= 2024 && (1..=12).contains(&t.month));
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
    line(
        "process_image_partitions",
        if c.read_process_image_partitions(None).is_ok() {
            "answered"
        } else {
            "refused"
        },
    );
    c.force_bit(Area::Outputs, 0, 3, true)?;
    line("force_bit", hex::encode(&c.ab_read(0, 1)?));
    c.disconnect();
    let mut logo = Logo::connect("127.0.0.1", 0x1000, 0x2000, options.clone())?;
    logo.write("VW50", -300)?;
    logo.write("V52", 200)?;
    logo.write("VD54", 70000)?;
    logo.write("V58.5", 1)?;
    line(
        "logo",
        format!(
            "{} {} {} {} {}",
            logo.read("VW50")?,
            logo.read("V52")?,
            logo.read("VD54")?,
            logo.read("V58.5")?,
            logo.read("V58.4")?
        ),
    );
    logo.disconnect();
    Ok(())
}

/// A value as python-snap7's `read_tag` result prints.
fn show(values: &[Value]) -> String {
    match values {
        [Value::Bool(b)] => b.to_string(),
        [Value::Int(i)] => i.to_string(),
        [Value::Nat(n)] => n.to_string(),
        [Value::Chars(c)] => c.iter().map(|&b| char::from(b)).collect(),
        other => format!("{other:?}"),
    }
}

/// A value as it prints inside a Python list.
fn show_item(values: &[Value]) -> String {
    match values {
        [Value::Chars(_)] => format!("'{}'", show(values)),
        _ => show(values),
    }
}
