//! The server emulator kinds.

use super::{bytes_hex, nat, payload, verdict};
use s7::internal::model::{Area, ClientState, Clock, Shared, serve};
use s7::internal::session::session;

fn parse_area(text: &str) -> Option<Area> {
    let [code, index, ro, data] = text.split('.').collect::<Vec<_>>()[..] else {
        return None;
    };
    Some(Area {
        code: nat(code)? as u8,
        index: u32::try_from(nat(index)?).ok()?,
        data: payload(data)?,
        read_only: ro == "1",
    })
}

fn parse_areas(text: &str) -> Option<Vec<Area>> {
    if text == "-" {
        Some(Vec::new())
    } else {
        text.split(',').map(parse_area).collect()
    }
}

fn show_areas(m: &Shared) -> String {
    if m.areas.is_empty() {
        return "-".into();
    }
    m.areas
        .iter()
        .map(|a| {
            format!(
                "{}.{}.{}.{}",
                a.code,
                a.index,
                u8::from(a.read_only),
                bytes_hex(&a.data)
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn clock(text: &str) -> Option<Clock> {
    let v = text
        .split('.')
        .map(|p| nat(p).and_then(|n| u32::try_from(n).ok()))
        .collect::<Option<Vec<u32>>>()?;
    let [year, month, day, hour, minute, second, millisecond, weekday] = v[..] else {
        return None;
    };
    Some(Clock {
        year,
        month,
        day,
        hour,
        minute,
        second,
        millisecond,
        weekday,
    })
}

pub fn run(parts: &[&str]) -> Option<String> {
    Some(match parts {
        ["serverjob", cpu, now, areas, pdus] => {
            let areas = parse_areas(areas)?;
            let pdus = pdus
                .split(',')
                .map(payload)
                .collect::<Option<Vec<Vec<u8>>>>()?;
            let mut m = Shared {
                cpu: nat(cpu)? as u8,
                areas,
            };
            let now = clock(now)?;
            let mut c = ClientState::default();
            let sent: Vec<String> = pdus
                .iter()
                .map(|pdu| {
                    let frames = serve(&now, &mut m, &mut c, pdu);
                    if frames.is_empty() {
                        "-".to_string()
                    } else {
                        frames
                            .iter()
                            .map(|f| bytes_hex(f))
                            .collect::<Vec<_>>()
                            .join("+")
                    }
                })
                .collect();
            verdict([sent.join(";"), m.cpu.to_string(), show_areas(&m)])
        }
        ["serversession", cpu, now, areas, stream] => {
            let mut m = Shared {
                cpu: nat(cpu)? as u8,
                areas: parse_areas(areas)?,
            };
            let now = clock(now)?;
            let out = session(&now, &mut m, &payload(stream)?);
            verdict([bytes_hex(&out), m.cpu.to_string(), show_areas(&m)])
        }
        _ => return None,
    })
}
