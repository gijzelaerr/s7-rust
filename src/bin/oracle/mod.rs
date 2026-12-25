//! The verdict for one oracle request line.

mod devices;
mod server;
mod tags;

use s7::BlockType;
use s7::internal::blocks;
use s7::internal::{hex, pdu, routing, userdata};
use s7::{datetime, szl};

fn verdict<I: IntoIterator<Item = String>>(fields: I) -> String {
    let mut s = String::from("accept");
    for f in fields {
        s.push(' ');
        s.push_str(&f);
    }
    s
}

const REJECT: &str = "reject";

/// Hex argument; `-` is empty.
fn payload(text: &str) -> Option<Vec<u8>> {
    if text == "-" {
        Some(Vec::new())
    } else {
        hex::decode(text)
    }
}

/// Hex of bytes, `-` when empty.
fn bytes_hex(data: &[u8]) -> String {
    if data.is_empty() {
        "-".into()
    } else {
        hex::encode(data)
    }
}

/// A natural number as Lean's `String.toNat?` reads it: decimal digits only (`_` separators allowed).
fn nat(text: &str) -> Option<u128> {
    if text.is_empty() || text.starts_with('_') || text.ends_with('_') {
        return None;
    }
    let mut v: u128 = 0;
    for ch in text.chars() {
        if ch == '_' {
            continue;
        }
        let d = ch.to_digit(10)?;
        v = v.checked_mul(10)?.checked_add(d as u128)?;
    }
    Some(v)
}

fn u16_of(n: u128) -> u16 {
    n as u16
}

fn u8_of(n: u128) -> u8 {
    n as u8
}

fn usize_of(n: u128) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

fn encoded(r: Result<Vec<u8>, s7::EncodeError>) -> String {
    match r {
        Ok(b) => verdict([hex::encode(&b)]),
        Err(_) => REJECT.into(),
    }
}

fn block_type(code: u128) -> Option<BlockType> {
    BlockType::from_code(code as u8)
}

fn run_encode(parts: &[&str]) -> Option<String> {
    let n = |i: usize| parts.get(i).and_then(|t| nat(t));
    Some(match parts {
        ["readclock", _] => encoded(userdata::encode_read_clock(u16_of(n(1)?))),
        ["listblocks", _] => encoded(blocks::encode_list_blocks(u16_of(n(1)?))),
        ["listblocksoftype", _, _] => {
            let (r, t) = (n(1)?, n(2)?);
            encoded(blocks::encode_list_blocks_of_type(
                u16_of(r),
                block_type(t)?,
            ))
        }
        ["blockinfo", _, _, _] => {
            let (r, t, num) = (n(1)?, n(2)?, n(3)?);
            encoded(blocks::encode_get_block_info(
                u16_of(r),
                block_type(t)?,
                usize_of(num),
            ))
        }
        ["szl", _, _, _] => encoded(userdata::encode_read_szl(
            u16_of(n(1)?),
            u16_of(n(2)?),
            u16_of(n(3)?),
        )),
        ["szlnext", _, _] => encoded(userdata::encode_read_szl_continuation(
            u16_of(n(1)?),
            u8_of(n(2)?),
        )),
        ["download", _, _, _, _, _] => {
            let (r, t, num, load, mc7) = (n(1)?, n(2)?, n(3)?, n(4)?, n(5)?);
            encoded(blocks::encode_request_download(
                u16_of(r),
                block_type(t)?,
                usize_of(num),
                usize_of(load),
                usize_of(mc7),
            ))
        }
        ["dlfrag", _, _, h] => {
            let (r, last, data) = (n(1)?, n(2)?, payload(h)?);
            encoded(blocks::encode_download_fragment_response(
                u16_of(r),
                last != 0,
                &data,
            ))
        }
        ["startupload", _, _, _] => {
            let (r, t, num) = (n(1)?, n(2)?, n(3)?);
            encoded(blocks::encode_start_upload(
                u16_of(r),
                block_type(t)?,
                usize_of(num),
            ))
        }
        ["upload", _, _] => encoded(blocks::encode_upload(u16_of(n(1)?), u8_of(n(2)?))),
        ["endupload", _, _] => encoded(blocks::encode_end_upload(u16_of(n(1)?), u8_of(n(2)?))),
        ["compress", _] => encoded(blocks::encode_compress(u16_of(n(1)?))),
        ["copyramrom", _] => encoded(blocks::encode_copy_ram_to_rom(u16_of(n(1)?))),
        ["plcstop", _] => encoded(userdata::encode_plc_stop(u16_of(n(1)?))),
        ["plchot", _] => encoded(userdata::encode_plc_hot_start(u16_of(n(1)?))),
        ["plccold", _] => encoded(userdata::encode_plc_cold_start(u16_of(n(1)?))),
        ["dlended", _] => encoded(blocks::encode_download_ended_response(u16_of(n(1)?))),
        ["insert", _, _, _] => {
            let (r, t, num) = (n(1)?, n(2)?, n(3)?);
            encoded(blocks::encode_insert_block(
                u16_of(r),
                block_type(t)?,
                usize_of(num),
            ))
        }
        ["dbread", _, _, _, _] => {
            let (r, db, start, size) = (n(1)?, n(2)?, n(3)?, n(4)?);
            encoded(pdu::encode_db_read(
                u16_of(r),
                u16_of(db),
                usize_of(start),
                usize_of(size),
            ))
        }
        _ => return None,
    })
}

fn response(hex_text: &str) -> Option<pdu::Response> {
    pdu::decode_response(&payload(hex_text)?).ok()
}

fn run_core(parts: &[&str]) -> Option<String> {
    let n = |i: usize| parts.get(i).and_then(|t| nat(t));
    Some(match parts {
        ["enc", "routedcr", _, _, _, _, a, _, _] => {
            let (r, l, s1, s2, addr, t, e) =
                (n(2)?, n(3)?, n(4)?, n(5)?, payload(a)?, n(7)?, n(8)?);
            if s1 > 65535 || s2 > 65535 || t > 65535 || !(1..=16).contains(&addr.len()) {
                return Some(REJECT.into());
            }
            let target = routing::Target {
                subnet_first: s1 as u16,
                subnet_second: s2 as u16,
                address: addr,
                tsap: t as u16,
            };
            verdict([hex::encode(&routing::encode_routed_connection_request(
                u16_of(r),
                u16_of(l),
                &target,
                u8_of(e),
            ))])
        }
        ["enc", rest @ ..] => run_encode(rest)?,
        ["routedtsap", h] => {
            let t = routing::decode_called_tsap(&payload(h)?)?;
            verdict([
                t.subnet_first.to_string(),
                t.subnet_second.to_string(),
                hex::encode(&t.address),
                t.tsap.to_string(),
            ])
        }
        ["value", kind, h] => {
            let b = payload(h)?;
            let one = |v: Option<String>| v.map_or(REJECT.to_string(), |v| verdict([v]));
            match *kind {
                "date" => one(datetime::decode_date(&b).map(|v| v.to_string())),
                "tod" => one(datetime::decode_tod(&b).map(|v| v.to_string())),
                "ltod" => one(datetime::decode_ltod(&b).map(|v| v.to_string())),
                "ldt" => one(datetime::decode_ldt(&b).map(|v| v.to_string())),
                "char" => one(datetime::decode_char(&b).map(|v| v.to_string())),
                "wchar" => one(datetime::decode_wchar(&b).map(|v| v.to_string())),
                "s5time" => one(datetime::decode_s5time(&b).map(|v| v.to_string())),
                "time" => one(datetime::decode_time(&b).map(|v| v.to_string())),
                "ltime" => one(datetime::decode_ltime(&b).map(|v| v.to_string())),
                "dt" => {
                    let v = datetime::decode_dt(&b)?;
                    verdict(
                        [
                            v.year,
                            v.month,
                            v.day,
                            v.hour,
                            v.minute,
                            v.second,
                            v.millisecond,
                            v.weekday,
                        ]
                        .map(|x| x.to_string()),
                    )
                }
                "dtl" => {
                    let v = datetime::decode_dtl(&b)?;
                    verdict(
                        [
                            v.year,
                            v.month,
                            v.day,
                            v.weekday,
                            v.hour,
                            v.minute,
                            v.second,
                            v.nanosecond,
                        ]
                        .map(|x| x.to_string()),
                    )
                }
                _ => REJECT.into(),
            }
        }
        ["diagbuf", h] => {
            let d = payload(h)?;
            if d.len() < 4 {
                return None;
            }
            let szl = userdata::Szl {
                id: 0x00a0,
                index: 0,
                record_length: u16::from_be_bytes([d[0], d[1]]),
                record_count: u16::from_be_bytes([d[2], d[3]]),
                data: d[4..].to_vec(),
            };
            let es = szl::parse_diagnostic_buffer(&szl).ok()?;
            verdict(es.iter().map(|e| {
                format!(
                    "{}:{}:{}",
                    e.event_id,
                    hex::encode(&e.info),
                    hex::encode(&e.timestamp)
                )
            }))
        }
        ["szlrecord", h] => {
            let d = payload(h)?;
            let c = szl::cpu_info(&d);
            let state = match szl::cpu_state(&d) {
                None => "raise",
                Some(szl::CpuStatus::Run) => "run",
                Some(szl::CpuStatus::Stop) => "stop",
                Some(szl::CpuStatus::Unknown) => "unknown",
            };
            let cp = szl::cp_info(&d);
            let o = szl::order_code(&d);
            let p = szl::protection(&d);
            verdict([
                [
                    &c.module_type_name,
                    &c.serial_number,
                    &c.as_name,
                    &c.copyright,
                    &c.module_name,
                ]
                .map(|f| bytes_hex(f))
                .join(":"),
                state.into(),
                format!(
                    "{}:{}:{}:{}",
                    cp.max_pdu_length, cp.max_connections, cp.max_mpi_rate, cp.max_bus_rate
                ),
                format!("{}:{}:{}:{}", bytes_hex(&o.code), o.v1, o.v2, o.v3),
                format!(
                    "{}:{}:{}:{}:{}",
                    p.sch_schal, p.sch_par, p.sch_rel, p.bart_sch, p.anl_sch
                ),
            ])
        }
        ["userdata", _, _, _, h] => {
            let r =
                userdata::decode_response(u16_of(n(1)?), u8_of(n(2)?), u8_of(n(3)?), &payload(h)?)
                    .ok()?;
            verdict([
                r.sequence.to_string(),
                if r.has_more_data { "1" } else { "0" }.into(),
                hex::encode(&r.payload),
            ])
        }
        ["dlreq", _, _, _, h] => {
            let (f, t, num) = (n(1)?, n(2)?, n(3)?);
            let bt = block_type(t)?;
            let job = pdu::decode_job(&payload(h)?).ok()?;
            blocks::validate_download_service_request(&job, u8_of(f), bt, usize_of(num)).ok()?;
            verdict([])
        }
        ["startupresp", _, h] => {
            let r = n(1)?;
            let s = blocks::decode_start_upload(u16_of(r), &response(h)?).ok()?;
            verdict([
                s.upload_id.to_string(),
                s.load_size.map_or("-".into(), |v| v.to_string()),
            ])
        }
        ["endupresp", _, h] => {
            blocks::decode_end_upload(u16_of(n(1)?), &response(h)?).ok()?;
            verdict([])
        }
        ["ctrlresp", _, _, h] => {
            userdata::decode_plc_control(u16_of(n(1)?), u8_of(n(2)?), &response(h)?).ok()?;
            verdict([])
        }
        ["upload", _, h] => {
            let f = blocks::decode_upload_fragment(u16_of(n(1)?), &response(h)?).ok()?;
            verdict([
                if f.is_last { "1" } else { "0" }.into(),
                hex::encode(&f.data),
            ])
        }
        ["read", _, _, h] => {
            let data = pdu::decode_area_read(
                u16_of(n(1)?),
                pdu::Area::DataBlocks,
                usize_of(n(2)?),
                &response(h)?,
            )
            .ok()?;
            verdict([hex::encode(&data)])
        }
        ["blockcounts", h] => {
            let c = blocks::decode_block_counts(&payload(h)?).ok()?;
            verdict([c.ob, c.fb, c.fc, c.sfb, c.sfc, c.db, c.sdb].map(|v| v.to_string()))
        }
        ["blocklist", h] => {
            let e = blocks::decode_block_entries(&payload(h)?).ok()?;
            verdict(e.iter().map(|e| e.number.to_string()))
        }
        ["blockinfo", h] => {
            let i = blocks::decode_block_info(&payload(h)?).ok()?;
            verdict([
                i.number.to_string(),
                i.mc7_size.to_string(),
                i.load_size.to_string(),
                i.local_data_size.to_string(),
                i.sbb_size.to_string(),
                i.checksum.to_string(),
                i.version.to_string(),
                i.flags.to_string(),
                i.language.to_string(),
            ])
        }
        ["clock", h] => {
            let t = userdata::decode_plc_date_time(&payload(h)?).ok()?;
            verdict(
                [
                    t.year,
                    t.month,
                    t.day,
                    t.hour,
                    t.minute,
                    t.second,
                    t.millisecond,
                    t.weekday,
                ]
                .map(|v| v.to_string()),
            )
        }
        _ => return None,
    })
}

pub fn run(line: &str) -> String {
    let parts: Vec<&str> = line.split(' ').filter(|p| !p.is_empty()).collect();
    run_core(&parts)
        .or_else(|| tags::run(&parts))
        .or_else(|| devices::run(&parts))
        .or_else(|| server::run(&parts))
        .unwrap_or_else(|| REJECT.into())
}
