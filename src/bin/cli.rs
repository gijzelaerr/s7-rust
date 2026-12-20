//! `s7-cli`: the command-line contract of s7-lean's `docs/CLI.md`.
//!
//! Read-only by default: every command that can change controller state needs `--allow-write`.

use std::process::ExitCode;
use std::time::Duration;

use s7::szl;
use s7::userdata::CpuState;
use s7::{Area, BlockType, Client, ConnectOptions, hex};

const USAGE: &str = "usage: s7-cli --host HOST [--port N] [--rack N] [--slot N] [--timeout-ms N]
              [--allow-write] COMMAND

--slot defaults to 2, the CPU slot of an S7-300/400; S7-1200 and S7-1500 CPUs are in slot 1.

read-only commands:
  read db DB START (SIZE | --as TYPE)   read bytes or one typed value from a data block
  read (i|q|m) START (SIZE | --as TYPE) read inputs, outputs or markers
  read (c|t) START COUNT                read COUNT counters or timers from number START:
                                        raw word, counter value or timer milliseconds
  info                                  order code, CPU, CP and protection information
  state                                 CPU operating state
  clock                                 PLC date and time
  blocks list                           block counts by type
  blocks info TYPE NUMBER               block metadata

commands that need --allow-write (they can change controller state):
  write db DB START (HEXBYTES | --as TYPE VALUE)
  write (i|q|m) START (HEXBYTES | --as TYPE VALUE)
  cpu (stop | hot-start | cold-start)
  blocks delete TYPE NUMBER

TYPE: u8 i8 u16 i16 u32 i32 u64 i64 real lreal bit:N   (write: integer types only)
BLOCKTYPE: ob db sdb fc sfc fb sfb

WARNING: s7-rust is experimental and has not been validated against any physical
controller. Do not use it on operating equipment without independent review.";

struct Options {
    host: Option<String>,
    port: u64,
    rack: u64,
    slot: u64,
    timeout_ms: u64,
    allow_write: bool,
}

type Fallible<T> = Result<T, String>;

fn parse_nat(text: &str) -> Option<u64> {
    if let Some(h) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if h.is_empty() {
            return None;
        }
        u64::from_str_radix(h, 16).ok()
    } else if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse().ok()
    } else {
        None
    }
}

fn nat(label: &str, text: &str) -> Fallible<u64> {
    parse_nat(text).ok_or_else(|| format!("{label} must be a nonnegative integer, got '{text}'"))
}

fn usize_arg(label: &str, text: &str) -> Fallible<usize> {
    usize::try_from(nat(label, text)?).map_err(|_| format!("{label} is too large"))
}

fn db_arg(text: &str) -> Fallible<u16> {
    u16::try_from(nat("DB", text)?).map_err(|_| "DB must be at most 65535".to_string())
}

fn from_hex(text: &str) -> Fallible<Vec<u8>> {
    let digits: String = text.chars().filter(|&c| c != ' ' && c != ':').collect();
    if !digits.len().is_multiple_of(2) {
        return Err("hex data must have an even number of digits".into());
    }
    if let Some(c) = digits.chars().find(|c| !c.is_ascii_hexdigit()) {
        return Err(format!("invalid hex digit '{c}'"));
    }
    hex::decode(&digits).ok_or_else(|| "invalid hex data".into())
}

fn area_of(text: &str) -> Option<Area> {
    match text {
        "i" => Some(Area::Inputs),
        "q" => Some(Area::Outputs),
        "m" => Some(Area::Markers),
        "db" => Some(Area::DataBlocks),
        _ => None,
    }
}

fn block_type(text: &str) -> Fallible<BlockType> {
    match text {
        "ob" | "db" | "sdb" | "fc" | "sfc" | "fb" | "sfb" => {
            Ok(BlockType::from_name(text).unwrap_or(BlockType::DB))
        }
        _ => Err(format!(
            "unknown block type '{text}' (use ob db sdb fc sfc fb sfb)"
        )),
    }
}

fn type_size(t: &str) -> Option<usize> {
    match t {
        "u8" | "i8" => Some(1),
        "u16" | "i16" => Some(2),
        "u32" | "i32" | "real" => Some(4),
        "u64" | "i64" | "lreal" => Some(8),
        _ if t.starts_with("bit:") => Some(1),
        _ => None,
    }
}

fn show_value(t: &str, d: &[u8]) -> Fallible<String> {
    let a = |n: usize| -> Fallible<&[u8]> {
        d.get(..n)
            .ok_or_else(|| "decode failed: short reply".to_string())
    };
    Ok(match t {
        "u8" => a(1)?[0].to_string(),
        "i8" => (a(1)?[0] as i8).to_string(),
        "u16" => u16::from_be_bytes(a(2)?.try_into().unwrap_or_default()).to_string(),
        "i16" => i16::from_be_bytes(a(2)?.try_into().unwrap_or_default()).to_string(),
        "u32" => u32::from_be_bytes(a(4)?.try_into().unwrap_or_default()).to_string(),
        "i32" => i32::from_be_bytes(a(4)?.try_into().unwrap_or_default()).to_string(),
        "u64" => u64::from_be_bytes(a(8)?.try_into().unwrap_or_default()).to_string(),
        "i64" => i64::from_be_bytes(a(8)?.try_into().unwrap_or_default()).to_string(),
        "real" => format!(
            "{:.6}",
            f32::from_be_bytes(a(4)?.try_into().unwrap_or_default())
        ),
        "lreal" => format!(
            "{:.6}",
            f64::from_be_bytes(a(8)?.try_into().unwrap_or_default())
        ),
        _ => {
            let bit = t[4..]
                .parse::<u8>()
                .ok()
                .filter(|&b| b < 8)
                .ok_or("bit index must be 0-7")?;
            (a(1)?[0] >> bit & 1 == 1).to_string()
        }
    })
}

fn encode_value(t: &str, text: &str) -> Fallible<Vec<u8>> {
    let value: i128 = text
        .parse()
        .map_err(|_| format!("value must be an integer, got '{text}'"))?;
    let (low, high, size): (i128, i128, usize) = match t {
        "u8" => (0, 255, 1),
        "i8" => (-128, 127, 1),
        "u16" => (0, 65535, 2),
        "i16" => (-32768, 32767, 2),
        "u32" => (0, u32::MAX.into(), 4),
        "i32" => (i32::MIN.into(), i32::MAX.into(), 4),
        "u64" => (0, u64::MAX.into(), 8),
        "i64" => (i64::MIN.into(), i64::MAX.into(), 8),
        _ => {
            return Err(format!(
                "typed writes support integer types only, got '{t}'"
            ));
        }
    };
    if value < low || value > high {
        return Err(format!("{value} is out of range for {t}"));
    }
    Ok(value.to_be_bytes()[16 - size..].to_vec())
}

fn is_mutating(cmd: &[String]) -> bool {
    matches!(cmd.first().map(String::as_str), Some("write" | "cpu"))
        || (cmd.first().map(String::as_str) == Some("blocks")
            && cmd.get(1).map(String::as_str) == Some("delete"))
}

fn bcd3(word: u16) -> Option<u32> {
    let (o, t, h) = (word & 0xf, (word >> 4) & 0xf, (word >> 8) & 0xf);
    (o < 10 && t < 10 && h < 10).then(|| u32::from(h) * 100 + u32::from(t) * 10 + u32::from(o))
}

fn timer_base_ms(word: u16) -> u32 {
    match (word >> 12) & 3 {
        0 => 10,
        1 => 100,
        2 => 1000,
        _ => 10000,
    }
}

fn read_counter_timer(client: &mut Client, area: Area, start: &str, count: &str) -> Fallible<()> {
    let start = usize_arg("START", start)?;
    let count = usize_arg("COUNT", count)?;
    let data = client
        .read_area(area, 0, start, count)
        .map_err(|e| e.to_string())?;
    for (i, w) in data.as_chunks::<2>().0.iter().enumerate() {
        let word = u16::from_be_bytes([w[0], w[1]]);
        let decoded = if area == Area::Counters {
            bcd3(word).map_or("not BCD".to_string(), |v| v.to_string())
        } else {
            match bcd3(word) {
                Some(v) => format!(
                    "{} ms ({v} x {} ms)",
                    v * timer_base_ms(word),
                    timer_base_ms(word)
                ),
                None => "not BCD".into(),
            }
        };
        let prefix = if area == Area::Counters { "C" } else { "T" };
        println!("{prefix}{} {:04x} {decoded}", start + i, word);
    }
    Ok(())
}

fn area_and_start<'a>(
    area_text: &str,
    rest: &'a [String],
    write: bool,
) -> Fallible<(Area, u16, usize, &'a [String])> {
    let area = area_of(area_text).ok_or_else(|| {
        if write {
            format!("unknown area '{area_text}' (use db i q m)")
        } else {
            format!("unknown area '{area_text}' (use db i q m, or c t START COUNT)")
        }
    })?;
    let (db, rest) = if area == Area::DataBlocks {
        let (db, rest) = rest.split_first().ok_or(USAGE)?;
        (db_arg(db)?, rest)
    } else {
        (0, rest)
    };
    let (start, spec) = rest.split_first().ok_or(USAGE)?;
    Ok((area, db, usize_arg("START", start)?, spec))
}

fn info(client: &mut Client, connect: &dyn Fn() -> Fallible<Client>) -> Fallible<()> {
    type Part = fn(&mut Client) -> Result<String, s7::Error>;
    let parts: [(&str, Part); 4] = [
        ("order code", |c| {
            let o = c.get_order_code()?;
            Ok(format!(
                "order code: {} version {}.{}.{}",
                String::from_utf8_lossy(&o.code),
                o.v1,
                o.v2,
                o.v3
            ))
        }),
        ("CPU information", |c| {
            let i: szl::CpuInfo = c.get_cpu_info()?;
            let t = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            Ok(format!(
                "module type: {}\nserial number: {}\nAS name: {}\ncopyright: {}\nmodule name: {}",
                t(&i.module_type_name),
                t(&i.serial_number),
                t(&i.as_name),
                t(&i.copyright),
                t(&i.module_name)
            ))
        }),
        ("CP information", |c| {
            let i = c.get_cp_info()?;
            Ok(format!(
                "max PDU length: {}\nmax connections: {}\nmax MPI rate: {}\nmax bus rate: {}",
                i.max_pdu_length, i.max_connections, i.max_mpi_rate, i.max_bus_rate
            ))
        }),
        ("protection", |c| {
            let p = c.get_protection()?;
            Ok(format!(
                "protection: sch_schal {} sch_par {} sch_rel {} bart_sch {} anl_sch {}",
                p.sch_schal, p.sch_par, p.sch_rel, p.bart_sch, p.anl_sch
            ))
        }),
    ];
    let mut replaced: Option<Client> = None;
    let mut refused = Vec::new();
    for (label, part) in parts {
        let current = replaced.as_mut().unwrap_or(client);
        match part(current) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("error: {label}: {e}");
                refused.push(label);
                if !current.is_connected() {
                    replaced = Some(connect()?);
                }
            }
        }
    }
    if refused.is_empty() {
        Ok(())
    } else {
        Err(format!("the controller refused: {}", refused.join(", ")))
    }
}

fn run_command(
    client: &mut Client,
    connect: &dyn Fn() -> Fallible<Client>,
    cmd: &[String],
) -> Fallible<()> {
    let words: Vec<&str> = cmd.iter().map(String::as_str).collect();
    let e = |e: s7::Error| e.to_string();
    match words.as_slice() {
        ["read", "c", start, count] => read_counter_timer(client, Area::Counters, start, count),
        ["read", "t", start, count] => read_counter_timer(client, Area::Timers, start, count),
        ["read", area, ..] => {
            let (area, db, start, spec) = area_and_start(area, &cmd[2..], false)?;
            match spec {
                [size] => {
                    let data = client
                        .read_area(area, db, start, usize_arg("SIZE", size)?)
                        .map_err(e)?;
                    println!("{}", hex::encode(&data));
                }
                [flag, t] if flag == "--as" => {
                    let size = type_size(t).ok_or_else(|| format!("unknown type '{t}'"))?;
                    if let Some(bit) = t.strip_prefix("bit:")
                        && bit.parse::<u8>().ok().filter(|&b| b < 8).is_none()
                    {
                        return Err("bit index must be 0-7".into());
                    }
                    let data = client.read_area(area, db, start, size).map_err(e)?;
                    println!("{}", show_value(t, &data)?);
                }
                _ => return Err(USAGE.into()),
            }
            Ok(())
        }
        ["write", area, ..] => {
            let (area, db, start, spec) = area_and_start(area, &cmd[2..], true)?;
            let payload = match spec {
                [h] => from_hex(h)?,
                [flag, t, v] if flag == "--as" => encode_value(t, v)?,
                _ => return Err(USAGE.into()),
            };
            client.write_area(area, db, start, &payload).map_err(e)?;
            println!(
                "wrote {} byte(s); the controller acknowledged the write",
                payload.len()
            );
            Ok(())
        }
        ["info"] => info(client, connect),
        ["state"] => {
            let state = client.get_cpu_state().map_err(e)?;
            println!(
                "{}",
                match state {
                    CpuState::Running => "CpuState.running",
                    CpuState::Stopped => "CpuState.stopped",
                    CpuState::Unknown => "CpuState.unknown",
                }
            );
            Ok(())
        }
        ["clock"] => {
            let t = client.get_plc_datetime().map_err(e)?;
            println!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} weekday {}",
                t.year, t.month, t.day, t.hour, t.minute, t.second, t.millisecond, t.weekday
            );
            Ok(())
        }
        ["blocks", "list"] => {
            let c = client.list_blocks().map_err(e)?;
            println!(
                "OB {} FB {} FC {} SFB {} SFC {} DB {} SDB {}",
                c.ob, c.fb, c.fc, c.sfb, c.sfc, c.db, c.sdb
            );
            Ok(())
        }
        ["blocks", "info", t, number] => {
            let bt = block_type(t)?;
            let i = client
                .get_block_info(bt, usize_arg("NUMBER", number)?)
                .map_err(e)?;
            println!("number: {}", i.number);
            println!("block type (outer byte): {}", i.block_type);
            println!("sub block type: {}", i.sub_block_type);
            println!("language: {}", i.language);
            println!("flags: {}", i.flags);
            println!("MC7 size: {}", i.mc7_size);
            println!("load size: {}", i.load_size);
            println!("local data size: {}", i.local_data_size);
            println!("SBB size: {}", i.sbb_size);
            println!("checksum: {}", i.checksum);
            println!("version: {}", i.version);
            println!("code date (raw): {}", hex::encode(&i.code_date_raw));
            println!(
                "interface date (raw): {}",
                hex::encode(&i.interface_date_raw)
            );
            println!("author: {}", i.author);
            println!("family: {}", i.family);
            println!("name: {}", i.name);
            Ok(())
        }
        ["blocks", "delete", t, number] => {
            let bt = block_type(t)?;
            client.delete(bt, usize_arg("NUMBER", number)?).map_err(e)?;
            println!("block deleted");
            Ok(())
        }
        ["cpu", "stop"] => client
            .plc_stop()
            .map(|_| println!("stop acknowledged"))
            .map_err(e),
        ["cpu", "hot-start"] => client
            .plc_hot_start()
            .map(|_| println!("hot start acknowledged"))
            .map_err(e),
        ["cpu", "cold-start"] => client
            .plc_cold_start()
            .map(|_| println!("cold start acknowledged"))
            .map_err(e),
        _ => Err(USAGE.into()),
    }
}

fn run(args: &[String]) -> Fallible<()> {
    let mut o = Options {
        host: None,
        port: 102,
        rack: 0,
        slot: 2,
        timeout_ms: 5000,
        allow_write: false,
    };
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1);
        match (args[i].as_str(), value) {
            ("--host", Some(v)) => o.host = Some(v.clone()),
            ("--port", Some(v)) => o.port = nat("--port", v)?,
            ("--rack", Some(v)) => o.rack = nat("--rack", v)?,
            ("--slot", Some(v)) => o.slot = nat("--slot", v)?,
            ("--timeout-ms", Some(v)) => o.timeout_ms = nat("--timeout-ms", v)?,
            ("--allow-write", _) => {
                o.allow_write = true;
                i += 1;
                continue;
            }
            _ => break,
        }
        i += 2;
    }
    let command = &args[i..];
    let host = o
        .host
        .clone()
        .ok_or_else(|| format!("--host is required\n\n{USAGE}"))?;
    if o.port > 65535 {
        return Err("--port must be at most 65535".into());
    }
    if command.is_empty() {
        return Err(USAGE.into());
    }
    if is_mutating(command) && !o.allow_write {
        return Err(
            "this command can change controller state; repeat it with --allow-write".into(),
        );
    }
    let rack = u8::try_from(o.rack).map_err(|_| "--rack is too large".to_string())?;
    let slot = u8::try_from(o.slot).map_err(|_| "--slot is too large".to_string())?;
    eprintln!("s7-cli: experimental; not validated against any physical controller.");
    let timeout = Duration::from_millis(o.timeout_ms);
    let options = ConnectOptions {
        port: o.port as u16,
        connect_timeout: timeout,
        receive_timeout: timeout,
        ..ConnectOptions::default()
    };
    let connect = || -> Fallible<Client> {
        Client::connect_with(&host, rack, slot, options.clone()).map_err(|e| {
            if slot == 1 {
                e.to_string()
            } else {
                format!("{e}\nhint: S7-1200 and S7-1500 CPUs are in slot 1; try --slot 1")
            }
        })
    };
    let mut client = connect()?;
    let result = run_command(&mut client, &connect, command);
    client.disconnect();
    result
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}
