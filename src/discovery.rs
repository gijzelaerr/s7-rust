//! PROFINET DCP Identify (discovery) frames, as python-snap7's `snap7.discovery` sends and
//! reads them through `pnio-dcp`; a port of s7-lean's `Discovery`.
//!
//! This module builds the Identify request and reads Identify responses into [`Device`]s.
//! Sending and receiving raw Ethernet frames (EtherType 0x8892) needs a raw socket, which the
//! Rust standard library does not offer: pass the bytes through the packet library of your
//! platform.

use crate::error::DecodeError;

/// The multicast address of Identify-All requests.
pub const IDENTIFY_MULTICAST: [u8; 6] = [0x01, 0x0e, 0xcf, 0x00, 0x00, 0x00];
/// The PROFINET EtherType.
pub const ETHER_TYPE: u16 = 0x8892;

/// One DCP block: option, suboption and value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub opt: u8,
    pub subopt: u8,
    pub value: Vec<u8>,
}

/// A DCP frame on Ethernet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub frame_id: u16,
    pub service_id: u8,
    pub service_type: u8,
    pub xid: u32,
    /// The response delay (reserved, 0, in responses).
    pub delay: u16,
    pub blocks: Vec<Tlv>,
    /// Ethernet padding after the DCP data.
    pub padding: Vec<u8>,
}

fn fail<T>(why: &'static str) -> Result<T, DecodeError> {
    Err(DecodeError::field(0, why))
}

fn tlv_bytes(blocks: &[Tlv]) -> Vec<u8> {
    let mut out = Vec::new();
    for t in blocks {
        out.extend_from_slice(&[t.opt, t.subopt]);
        out.extend_from_slice(&(t.value.len() as u16).to_be_bytes());
        out.extend_from_slice(&t.value);
        if t.value.len() % 2 == 1 {
            out.push(0);
        }
    }
    out
}

fn decode_tlvs(mut data: &[u8]) -> Result<Vec<Tlv>, DecodeError> {
    let mut blocks = Vec::new();
    while !data.is_empty() {
        let [opt, subopt, l1, l2, rest @ ..] = data else {
            return fail("truncated DCP block header");
        };
        let n = usize::from(u16::from_be_bytes([*l1, *l2]));
        if rest.len() < n {
            return fail("DCP block longer than the data");
        }
        let (value, mut after) = rest.split_at(n);
        if n % 2 == 1 {
            match after {
                [0, a @ ..] => after = a,
                [_, ..] => return fail("DCP block padding is not zero"),
                [] => return fail("DCP block padding missing"),
            }
        }
        blocks.push(Tlv {
            opt: *opt,
            subopt: *subopt,
            value: value.to_vec(),
        });
        data = after;
    }
    Ok(blocks)
}

impl Frame {
    /// The frame's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let data = tlv_bytes(&self.blocks);
        let mut out = Vec::with_capacity(26 + data.len() + self.padding.len());
        out.extend_from_slice(&self.dst);
        out.extend_from_slice(&self.src);
        out.extend_from_slice(&ETHER_TYPE.to_be_bytes());
        out.extend_from_slice(&self.frame_id.to_be_bytes());
        out.extend_from_slice(&[self.service_id, self.service_type]);
        out.extend_from_slice(&self.xid.to_be_bytes());
        out.extend_from_slice(&self.delay.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend(data);
        out.extend_from_slice(&self.padding);
        out
    }

    /// The strict reading of a DCP frame: every length must match and pad bytes be zero.
    pub fn decode(bytes: &[u8]) -> Result<Frame, DecodeError> {
        if bytes.len() < 12 {
            return fail("truncated Ethernet header");
        }
        let (dst, src, r) = (&bytes[..6], &bytes[6..12], &bytes[12..]);
        let [
            e1,
            e2,
            f1,
            f2,
            si,
            st,
            x0,
            x1,
            x2,
            x3,
            d1,
            d2,
            l1,
            l2,
            rest @ ..,
        ] = r
        else {
            return fail("truncated DCP header");
        };
        if u16::from_be_bytes([*e1, *e2]) != ETHER_TYPE {
            return fail("not a PROFINET frame");
        }
        let n = usize::from(u16::from_be_bytes([*l1, *l2]));
        if rest.len() < n {
            return fail("DCP data longer than the frame");
        }
        let (data, padding) = rest.split_at(n);
        Ok(Frame {
            dst: dst.try_into().unwrap_or_default(),
            src: src.try_into().unwrap_or_default(),
            frame_id: u16::from_be_bytes([*f1, *f2]),
            service_id: *si,
            service_type: *st,
            xid: u32::from_be_bytes([*x0, *x1, *x2, *x3]),
            delay: u16::from_be_bytes([*d1, *d2]),
            blocks: decode_tlvs(data)?,
            padding: padding.to_vec(),
        })
    }

    /// Whether this is an Identify response: frame ID 0xFEFF, service 5, type response,
    /// reserved 0, and every block starting with its two-byte BlockInfo.
    pub fn is_identify_response(&self) -> bool {
        self.frame_id == 0xfeff
            && self.service_id == 0x05
            && self.service_type == 0x01
            && self.delay == 0
            && self.blocks.iter().all(|t| t.value.len() >= 2)
    }
}

/// The Identify request pnio-dcp sends to `dst` ([`IDENTIFY_MULTICAST`] for all devices).
pub fn identify_request(dst: [u8; 6], src: [u8; 6], xid: u32) -> Vec<u8> {
    Frame {
        dst,
        src,
        frame_id: 0xfefe,
        service_id: 0x05,
        service_type: 0x00,
        xid,
        delay: 0x80,
        blocks: vec![Tlv {
            opt: 0xff,
            subopt: 0xff,
            value: Vec::new(),
        }],
        padding: Vec::new(),
    }
    .encode()
}

/// An Identify response to this master's request (`mac`, `xid`), `Ok(None)` for one meant
/// for someone else.
pub fn response_for(mac: &[u8; 6], xid: u32, bytes: &[u8]) -> Result<Option<Frame>, DecodeError> {
    let f = Frame::decode(bytes)?;
    if !f.is_identify_response() {
        return fail("not a DCP Identify response");
    }
    Ok((f.dst == *mac && f.xid == xid).then_some(f))
}

/// A device that answered, as python-snap7's `Device`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Device {
    /// The name of station.
    pub name: String,
    pub ip: Vec<u8>,
    pub mac: [u8; 6],
    pub netmask: Vec<u8>,
    pub gateway: Vec<u8>,
    /// The device family.
    pub family: String,
}

fn text(v: &[u8], why: &'static str) -> Result<String, DecodeError> {
    let end = v.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    String::from_utf8(v[..end].to_vec()).or_else(|_| fail(why))
}

impl Device {
    /// The device python-snap7 makes of an Identify response; a later block replaces an
    /// earlier one.
    pub fn of(f: &Frame) -> Result<Device, DecodeError> {
        let mut d = Device {
            mac: f.src,
            ..Device::default()
        };
        for t in &f.blocks {
            let v = t.value.get(2..).unwrap_or_default();
            match (t.opt, t.subopt) {
                (2, 2) => d.name = text(v, "name of station is not UTF-8")?,
                (1, 2) => {
                    if v.len() != 12 {
                        return fail("IP block is not 12 bytes");
                    }
                    d.ip = v[..4].to_vec();
                    d.netmask = v[4..8].to_vec();
                    d.gateway = v[8..].to_vec();
                }
                (2, 1) => d.family = text(v, "device family is not UTF-8")?,
                _ => {}
            }
        }
        Ok(d)
    }

    fn dotted(v: &[u8]) -> String {
        v.iter().map(u8::to_string).collect::<Vec<_>>().join(".")
    }

    /// The IP address as text (empty when the device sent none).
    pub fn ip_text(&self) -> String {
        Self::dotted(&self.ip)
    }

    /// The netmask as text.
    pub fn netmask_text(&self) -> String {
        Self::dotted(&self.netmask)
    }

    /// The gateway as text.
    pub fn gateway_text(&self) -> String {
        Self::dotted(&self.gateway)
    }

    /// The MAC address as `aa:bb:cc:dd:ee:ff`.
    pub fn mac_text(&self) -> String {
        self.mac
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}
