//! python-snap7's server ISO connection (`ServerISOConnection` in `_handle_client`) on the bytes
//! one client sends, a port of s7-lean's `ServerSession`.

use super::model::{ClientState, Clock, Shared, serve};

/// What `_parse_cotp_cr` keeps of a connection request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso {
    pub dst_ref: u16,
    pub tpdu_size: u8,
    pub calling: Option<Vec<u8>>,
    pub called: Option<Vec<u8>>,
}

fn val16(h: u8, l: u8) -> usize {
    usize::from(h) * 256 + usize::from(l)
}

/// `_parse_cotp_cr`: only the TPDU type is checked.
pub fn parse_cr(payload: &[u8]) -> Option<Iso> {
    let [_, t, _, _, s1, s2, _, params @ ..] = payload else {
        return None;
    };
    if *t != 0xe0 {
        return None;
    }
    let mut iso = Iso {
        dst_ref: u16::from_be_bytes([*s1, *s2]),
        tpdu_size: 0x0a,
        calling: None,
        called: None,
    };
    let mut rest = params;
    while let [code, len, tail @ ..] = rest {
        let n = usize::from(*len);
        if tail.len() < n {
            break;
        }
        let value = &tail[..n];
        match (*code, value) {
            (0xc0, [e]) if (7..=13).contains(e) => iso.tpdu_size = *e,
            (0xc1, _) => iso.calling = Some(value.to_vec()),
            (0xc2, _) => iso.called = Some(value.to_vec()),
            _ => {}
        }
        rest = &tail[n..];
    }
    Some(iso)
}

fn tpkt(payload: &[u8]) -> Vec<u8> {
    let n = payload.len() + 4;
    let mut out = vec![3, 0, (n / 256) as u8, n as u8];
    out.extend_from_slice(payload);
    out
}

/// `_build_cotp_cc` in a TPKT frame; `None` when its length indicator would not fit a byte.
pub fn cc_bytes(iso: &Iso) -> Option<Vec<u8>> {
    let mut params = vec![0xc0, 1, iso.tpdu_size];
    for (code, v) in [(0xc1u8, &iso.calling), (0xc2, &iso.called)] {
        if let Some(v) = v {
            params.push(code);
            params.push(v.len() as u8);
            params.extend_from_slice(v);
        }
    }
    if 6 + params.len() > 255 {
        return None;
    }
    let mut p = vec![(6 + params.len()) as u8, 0xd0];
    p.extend_from_slice(&iso.dst_ref.to_be_bytes());
    p.extend_from_slice(&[0, 1, 0]);
    p.extend(params);
    Some(tpkt(&p))
}

/// `_build_cotp_dc` in a TPKT frame.
pub fn dc_bytes(iso: &Iso) -> Vec<u8> {
    let r = iso.dst_ref.to_be_bytes();
    tpkt(&[5, 0xc0, r[0], r[1], 0, 1])
}

/// `send_data`: one data frame; `None` when the TPKT length does not fit 16 bits.
pub fn send(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() + 7 > 65535 {
        return None;
    }
    let mut p = vec![2, 0xf0, 0x80];
    p.extend_from_slice(data);
    Some(tpkt(&p))
}

/// The most bytes `receive_data` reassembles.
pub const MAX_REASSEMBLED: usize = 1024 * 1024;

/// `accept_connection` on a byte stream: the confirmation, the connection and the rest.
fn accept(stream: &[u8]) -> Option<(Vec<u8>, Iso, &[u8])> {
    let [3, _, l1, l2, rest @ ..] = stream else {
        return None;
    };
    let n = val16(*l1, *l2);
    if n < 4 || rest.len() < n - 4 {
        return None;
    }
    let iso = parse_cr(&rest[..n - 4])?;
    Some((cc_bytes(&iso)?, iso, &rest[n - 4..]))
}

/// One COTP frame: its type, EOT byte and fragment, and the rest; `None` where the server
/// stops reading.
fn dt_step(stream: &[u8]) -> Option<(u8, u8, &[u8], &[u8])> {
    let [v, _, l1, l2, rest @ ..] = stream else {
        return None;
    };
    let n = val16(*l1, *l2);
    if *v != 3 || n <= 4 || rest.len() < n - 4 {
        return None;
    }
    match &rest[..n - 4] {
        [_, t, eot, fragment @ ..] => Some((*t, *eot, fragment, &rest[n - 4..])),
        _ => None,
    }
}

/// `receive_data`: the reassembled PDU and the rest, or the bytes sent before the
/// connection closes.
fn receive<'a>(iso: &Iso, mut stream: &'a [u8]) -> Result<(Vec<u8>, &'a [u8]), Vec<u8>> {
    let mut acc = Vec::new();
    loop {
        let (t, eot, fragment, rest) = dt_step(stream).ok_or_else(Vec::new)?;
        if t == 0x80 {
            return Err(dc_bytes(iso));
        }
        if t != 0xf0 || acc.len() + fragment.len() > MAX_REASSEMBLED {
            return Err(Vec::new());
        }
        acc.extend_from_slice(fragment);
        if eot & 0x80 != 0 {
            return Ok((acc, rest));
        }
        stream = rest;
    }
}

/// `_handle_client` on the bytes one client sends: what the server sends back. The shared
/// state changes as the jobs change it; the client's upload and download end with the
/// connection.
pub fn session(now: &Clock, m: &mut Shared, stream: &[u8]) -> Vec<u8> {
    let Some((cc, iso, mut rest)) = accept(stream) else {
        return Vec::new();
    };
    let mut out = cc;
    let mut c = ClientState::default();
    loop {
        match receive(&iso, rest) {
            Err(bytes) => {
                out.extend(bytes);
                return out;
            }
            Ok((pdu, after)) => {
                for frame in serve(now, m, &mut c, &pdu) {
                    match send(&frame) {
                        Some(b) => out.extend(b),
                        None => return out,
                    }
                }
                rest = after;
            }
        }
    }
}
