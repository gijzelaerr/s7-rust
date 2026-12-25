//! The LOGO!, Partner, PPI and discovery kinds.

use super::{bytes_hex, payload, verdict};
use s7::discovery;
use s7::internal::hex;
use s7::logo::{VmAddress, VmKind};
use s7::partner::{Ack, BsendUnit, Frame, Outcome, RecvState, UsendFrame};
use s7::ppi::{self, ExchangeError, Link, PpiArea, ReadError};

fn utf8(h: &str) -> Option<String> {
    String::from_utf8(payload(h)?).ok()
}

/// Lean's `String.toInt?`, saturated to `i64`.
fn int(text: &str) -> Option<i64> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let n = super::nat(digits)?;
    let v = i64::try_from(n).unwrap_or(i64::MAX);
    Some(if negative { -v } else { v })
}

fn ppi_fields(f: &ppi::Frame) -> Vec<String> {
    let n = |v: &u8| v.to_string();
    match f {
        ppi::Frame::Sc => ["sc", "-", "-", "-", "-"].map(String::from).to_vec(),
        ppi::Frame::Sd1 {
            destination,
            source,
            control,
        } => vec![
            "sd1".into(),
            n(destination),
            n(source),
            n(control),
            "-".into(),
        ],
        ppi::Frame::Sd2 {
            destination,
            source,
            control,
            payload,
        } => vec![
            "sd2".into(),
            n(destination),
            n(source),
            n(control),
            bytes_hex(payload),
        ],
        ppi::Frame::Sd3 {
            destination,
            source,
            control,
            payload,
        } => vec![
            "sd3".into(),
            n(destination),
            n(source),
            n(control),
            bytes_hex(payload),
        ],
    }
}

/// A serial port reading a fixed byte stream and recording each frame written.
struct Stream<'a> {
    input: &'a [u8],
    writes: Vec<Vec<u8>>,
}

impl std::io::Read for Stream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}

impl std::io::Write for Stream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writes.push(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn small(text: &str) -> Option<u32> {
    let n = super::nat(text)?;
    Some(u32::try_from(n).unwrap_or(u32::MAX))
}

pub fn run(parts: &[&str]) -> Option<String> {
    Some(match parts {
        ["logo", h, data] => {
            let a = VmAddress::parse(&utf8(h)?).ok()?;
            let data = payload(data)?;
            let (offset, size) = a.access();
            let kind = match a.kind {
                VmKind::Bit => "bit",
                VmKind::Byte => "byte",
                VmKind::Word => "word",
                VmKind::DWord => "dword",
            };
            verdict([
                kind.to_string(),
                a.start.to_string(),
                offset.to_string(),
                size.to_string(),
                hex::encode(a.to_string().as_bytes()),
                a.decode(&data).map_or("-".to_string(), |v| v.to_string()),
            ])
        }
        ["logowrite", h, value, current] => {
            let a = VmAddress::parse(&utf8(h)?).ok()?;
            let value = int(value)?;
            let [current] = payload(current)?[..] else {
                return None;
            };
            let data = a.encode(value, current)?;
            verdict([a.access().0.to_string(), hex::encode(&data)])
        }
        ["partner", h] => {
            let u = BsendUnit::decode(&payload(h)?).ok()?;
            verdict([
                u.pdu_ref.to_string(),
                u.sequence.to_string(),
                u.du_ref.to_string(),
                if u.last { "1" } else { "0" }.to_string(),
                u.r_id.to_string(),
                u.block_length.map_or("-".to_string(), |n| n.to_string()),
                hex::encode(&u.payload),
            ])
        }
        ["partnerack", h] => {
            let a = Ack::decode(&payload(h)?).ok()?;
            verdict([
                a.pdu_ref.to_string(),
                a.sequence.to_string(),
                a.error_code.to_string(),
            ])
        }
        ["usend", h] => {
            let f = UsendFrame::decode(&payload(h)?).ok()?;
            verdict(
                [f.pdu_ref.to_string(), f.r_id.to_string()]
                    .into_iter()
                    .chain(f.items.iter().map(|x| bytes_hex(x))),
            )
        }
        ["bsendrecv", counter, frames] => {
            let texts: Vec<&str> = if *frames == "-" {
                Vec::new()
            } else {
                frames.split(',').collect()
            };
            let frames = texts
                .iter()
                .map(|h| Frame::decode(&payload(h)?).ok())
                .collect::<Option<Vec<Frame>>>()?;
            let mut st = RecvState::new(u8::try_from(super::nat(counter)?).ok()?);
            match st.run(frames) {
                Ok(outcome) => {
                    let o = match outcome {
                        Outcome::Block(d) => format!("block:{}", bytes_hex(&d)),
                        Outcome::Usend(_) => "usend".to_string(),
                        Outcome::Incomplete => "incomplete".to_string(),
                    };
                    let acks = if st.acks.is_empty() {
                        "-".to_string()
                    } else {
                        st.acks
                            .iter()
                            .map(|(r, q)| format!("{r}.{q}"))
                            .collect::<Vec<_>>()
                            .join(",")
                    };
                    verdict([o, acks, st.counter.to_string()])
                }
                Err(_) => "accept error".to_string(),
            }
        }
        ["ppiframe", h] => verdict(ppi_fields(&ppi::decode_frame(&payload(h)?).ok()?)),
        ["ppiread", h] => {
            let data = payload(h)?;
            let mut stream: &[u8] = &data;
            match ppi::read_frame(&mut stream) {
                Ok(f) => verdict(ppi_fields(&f).into_iter().chain([bytes_hex(stream)])),
                Err(e) => verdict([
                    "error".to_string(),
                    match e {
                        ReadError::Timeout => "timeout",
                        ReadError::Protocol => "protocol",
                    }
                    .to_string(),
                    bytes_hex(stream),
                ]),
            }
        }
        ["ppiencode", kind, dst, src, ctl, h] => {
            let data = payload(h)?;
            let (d, s, c) = (small(dst)?, small(src)?, small(ctl)?);
            let r = match *kind {
                "sd1" => ppi::encode_sd1(d, s, c),
                "sd2" => ppi::encode_sd2(d, s, c, &data),
                "sd3" => ppi::encode_sd3(d, s, c, &data),
                _ => return None,
            };
            verdict([bytes_hex(&r.ok()?)])
        }
        ["ppiexchange", station, local, retries, pdu, stream] => {
            let link = Link {
                station: small(station)?,
                local_station: small(local)?,
                retries: small(retries)?,
            };
            let (pdu, input) = (payload(pdu)?, payload(stream)?);
            let mut port = Stream {
                input: &input,
                writes: Vec::new(),
            };
            let mut t = ppi::PpiTransport::new(&mut port, link);
            let result = t.exchange(&pdu);
            let writes = if port.writes.is_empty() {
                "-".to_string()
            } else {
                port.writes
                    .iter()
                    .map(|w| bytes_hex(w))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let res = match result {
                Ok(p) => format!("ok:{}", bytes_hex(&p)),
                Err(ExchangeError::Connection) => "connection".into(),
                Err(ExchangeError::Protocol) => "protocol".into(),
                Err(ExchangeError::Value) => "value".into(),
            };
            verdict([writes, res, bytes_hex(port.input)])
        }
        ["ppireq", op, reference, area, start, arg, pdu] => {
            let area = match *area {
                "s" => PpiArea::S,
                "sm" => PpiArea::Sm,
                "ai" => PpiArea::Ai,
                "aq" => PpiArea::Aq,
                "i" => PpiArea::I,
                "q" => PpiArea::Q,
                "m" => PpiArea::M,
                "v" => PpiArea::V,
                "c" => PpiArea::C,
                "t" => PpiArea::T,
                _ => return None,
            };
            let reference = super::nat(reference)? as u16;
            let start = u64::try_from(super::nat(start)?).ok()?;
            let pdu = usize::try_from(super::nat(pdu)?).ok()?;
            let r = match *op {
                "read" => ppi::read_request(
                    reference,
                    area,
                    start,
                    u64::try_from(super::nat(arg)?).ok()?,
                    pdu,
                ),
                "write" => ppi::write_request(reference, area, start, &payload(arg)?, pdu),
                _ => return None,
            };
            verdict([bytes_hex(&r.ok()?)])
        }
        ["dcpidentify", dst, src, xid] => {
            let dst: [u8; 6] = payload(dst)?.try_into().ok()?;
            let src: [u8; 6] = payload(src)?.try_into().ok()?;
            let xid = u32::try_from(super::nat(xid)?).ok()?;
            verdict([bytes_hex(&discovery::identify_request(dst, src, xid))])
        }
        ["dcpresponse", mac, xid, h] => {
            let mac = payload(mac)?;
            let data = payload(h)?;
            let xid = super::nat(xid)?;
            let frame = discovery::Frame::decode(&data).ok()?;
            if !frame.is_identify_response() {
                return None;
            }
            if frame.dst[..] != mac[..] || u128::from(frame.xid) != xid {
                return Some("accept ignored".to_string());
            }
            let d = discovery::Device::of(&frame).ok()?;
            verdict(
                ["device".to_string()].into_iter().chain(
                    [
                        d.name.as_bytes(),
                        &d.ip,
                        &d.netmask,
                        &d.gateway,
                        d.family.as_bytes(),
                        &d.mac,
                    ]
                    .map(bytes_hex),
                ),
            )
        }
        _ => return None,
    })
}
