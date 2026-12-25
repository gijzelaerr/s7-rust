//! The tag, value, DB specification and optimizer kinds.

use super::{nat, payload, verdict};
use s7::datetime::{Dt, Dtl};
use s7::internal::hex;
use s7::internal::optimizer::{self, ReadBlock, ReadItem};
use s7::tags::{Dialect, Tag, TagArea, parse_tag};
use s7::tagvalue::{Value, decode_tag, encode_tag};

fn utf8(h: &str) -> Option<String> {
    String::from_utf8(payload(h)?).ok()
}

fn int(text: &str) -> Option<i128> {
    match text.strip_prefix('-') {
        Some(rest) => nat(rest).and_then(|n| i128::try_from(n).ok()).map(|n| -n),
        None => nat(text).and_then(|n| i128::try_from(n).ok()),
    }
}

fn tag_of(datatype: &str, count: u128, bit: u128) -> Option<Tag> {
    Some(Tag {
        area: TagArea::DataBlock,
        db: 1,
        offset: 0,
        bit: u32::try_from(bit).ok()?,
        datatype: datatype.to_string(),
        count: u32::try_from(count).ok()?,
    })
}

fn fields8(text: &str) -> Option<[u32; 8]> {
    let v = text
        .split(':')
        .map(|p| nat(p).and_then(|n| u32::try_from(n).ok()))
        .collect::<Option<Vec<u32>>>()?;
    v.try_into().ok()
}

const SIGNED: [&str; 6] = ["SINT", "INT", "DINT", "LINT", "TIME", "LTIME"];

fn parse_scalar(datatype: &str, text: &str) -> Option<Value> {
    if datatype == "BOOL" {
        match text {
            "0" => Some(Value::Bool(false)),
            "1" => Some(Value::Bool(true)),
            _ => None,
        }
    } else if datatype.starts_with("STRING[") || datatype.starts_with("FSTRING[") {
        payload(text).map(Value::Chars)
    } else if datatype.starts_with("WSTRING[") {
        let b = payload(text)?;
        (b.len() % 2 == 0).then(|| {
            Value::WChars(
                b.chunks(2)
                    .map(|p| u16::from_be_bytes([p[0], p[1]]))
                    .collect(),
            )
        })
    } else if SIGNED.contains(&datatype) {
        int(text)
            .and_then(|v| i64::try_from(v).ok())
            .map(Value::Int)
    } else if datatype == "DT" {
        let [year, month, day, hour, minute, second, millisecond, weekday] = fields8(text)?;
        Some(Value::Dt(Dt {
            year,
            month,
            day,
            hour,
            minute,
            second,
            millisecond,
            weekday,
        }))
    } else if datatype == "DTL" {
        let [year, month, day, weekday, hour, minute, second, nanosecond] = fields8(text)?;
        Some(Value::Dtl(Dtl {
            year,
            month,
            day,
            weekday,
            hour,
            minute,
            second,
            nanosecond,
        }))
    } else {
        nat(text)
            .and_then(|n| u64::try_from(n).ok())
            .map(Value::Nat)
    }
}

fn text_hex(s: &str) -> String {
    hex::encode(s.as_bytes())
}

pub fn run(parts: &[&str]) -> Option<String> {
    Some(match parts {
        ["tag", strict, h] => {
            let (dialect, t) = parse_tag(&utf8(h)?, *strict == "1").ok()?;
            verdict([
                match dialect {
                    Dialect::Plc4x => "plc4x",
                    Dialect::NodeS7 => "nodes7",
                }
                .to_string(),
                t.area.name().to_string(),
                t.db.to_string(),
                t.offset.to_string(),
                t.bit.to_string(),
                text_hex(&t.datatype),
                t.count.to_string(),
                text_hex(&t.to_plc4x()),
            ])
        }
        ["noderender", strict, h] => {
            let (_, t) = parse_tag(&utf8(h)?, *strict == "1").ok()?;
            verdict([text_hex(&t.to_nodes7()?)])
        }
        ["dbspec", h] => {
            let dash = |s: &str| {
                if s.is_empty() {
                    "-".to_string()
                } else {
                    text_hex(s)
                }
            };
            verdict(s7::dbspec::parse_specification(&utf8(h)?).iter().map(|e| {
                let off = match e.offset() {
                    Some((b, Some(bit))) => format!("{b}.{bit}"),
                    Some((b, None)) => b.to_string(),
                    None => "-".to_string(),
                };
                format!(
                    "{}:{}:{}:{off}",
                    dash(&e.name),
                    dash(&e.index),
                    dash(&e.datatype)
                )
            }))
        }
        ["tagvalue", datatype, count, bit, h] => {
            let tag = tag_of(datatype, nat(count)?, nat(bit)?)?;
            verdict(decode_tag(&tag, &payload(h)?)?.iter().map(Value::text))
        }
        ["tagencode", datatype, count, bit, current, values] => {
            let tag = tag_of(datatype, nat(count)?, nat(bit)?)?;
            let current = payload(current)?;
            let values = values
                .split(',')
                .map(|v| parse_scalar(datatype, v))
                .collect::<Option<Vec<Value>>>()?;
            verdict([hex::encode(&encode_tag(&tag, &current, &values)?)])
        }
        ["optimize", g, m, pdu, k, items] => {
            let (g, m, pdu) = (nat(g)?, nat(m)?, nat(pdu)?);
            let k = usize::try_from(nat(k)?).ok()?;
            let specs: Vec<&str> = if *items == "-" {
                Vec::new()
            } else {
                items.split(',').collect()
            };
            let items = specs
                .iter()
                .enumerate()
                .map(|(index, spec)| {
                    let v = spec.split('.').map(nat).collect::<Option<Vec<u128>>>()?;
                    let [a, d, o, b, l] = v.as_slice() else {
                        return None;
                    };
                    Some(ReadItem {
                        area: u8::try_from(*a).ok()?,
                        db: u16::try_from(*d).ok()?,
                        offset: u64::try_from(*o).ok()?,
                        bit: u8::try_from(*b).ok()?,
                        length: u64::try_from(*l).ok()?,
                        index,
                    })
                })
                .collect::<Option<Vec<ReadItem>>>()?;
            let block = |b: &ReadBlock| {
                format!(
                    "{}.{}.{}.{}.{}",
                    b.area,
                    b.db,
                    b.start,
                    b.length,
                    b.items
                        .iter()
                        .map(|i| i.index.to_string())
                        .collect::<Vec<_>>()
                        .join("+")
                )
            };
            let sat = |n: u128| u64::try_from(n).unwrap_or(u64::MAX);
            verdict(
                optimizer::plan(sat(g), sat(m), sat(pdu), k, &items)
                    .iter()
                    .map(|p| p.iter().map(block).collect::<Vec<_>>().join("/")),
            )
        }
        _ => return None,
    })
}
