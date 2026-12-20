//! Partner (peer-to-peer) BSEND/BRCV and USEND/URCV frames, as python-snap7's
//! `snap7.partner` builds and reads them; a port of s7-lean's `Partner` and
//! `PartnerSequence`.
//!
//! BSEND data travels in USERDATA PDUs of function group 6. A block longer than one PDU is
//! split into data units, each acknowledged before the next is sent. USEND frames carry one
//! to four data blocks in one PDU, without acknowledgement.

use crate::error::DecodeError;

fn be16(n: u16) -> [u8; 2] {
    n.to_be_bytes()
}

fn val16(hi: u8, lo: u8) -> u16 {
    u16::from_be_bytes([hi, lo])
}

fn fail<T>(why: &'static str) -> Result<T, DecodeError> {
    Err(DecodeError::field(0, why))
}

/// One BSEND data unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BsendUnit {
    /// The S7 header's PDU reference, which the acknowledgement echoes.
    pub pdu_ref: u16,
    /// 0 in the first data unit of a block; the acknowledged sequence number after it.
    pub sequence: u8,
    /// The data-unit reference shared by every fragment of one block.
    pub du_ref: u8,
    /// No data unit of this block follows.
    pub last: bool,
    /// The R-ID that pairs BSEND with BRCV.
    pub r_id: u32,
    /// The length of the whole block, carried by the first data unit only.
    pub block_length: Option<u16>,
    pub payload: Vec<u8>,
}

impl BsendUnit {
    fn var_spec(&self) -> Vec<u8> {
        let mut v = vec![0x12, 0x06, 0x13, 0x00];
        v.extend_from_slice(&self.r_id.to_be_bytes());
        if let Some(n) = self.block_length {
            v.extend_from_slice(&be16(n));
        }
        v
    }

    /// `Partner._build_partner_data_pdu`.
    pub fn encode(&self) -> Vec<u8> {
        let spec = self.var_spec();
        let mut data = vec![0xff, 0x09];
        data.extend_from_slice(&be16((spec.len() + self.payload.len()) as u16));
        data.extend(spec);
        data.extend_from_slice(&self.payload);
        let mut out = vec![0x32, 0x07, 0x00, 0x00];
        out.extend_from_slice(&be16(self.pdu_ref));
        out.extend_from_slice(&be16(12));
        out.extend_from_slice(&be16(data.len() as u16));
        out.extend_from_slice(&[
            0x00,
            0x01,
            0x12,
            0x08,
            0x12,
            0x46,
            0x01,
            self.sequence,
            self.du_ref,
            if self.last { 0x00 } else { 0x01 },
            0x00,
            0x00,
        ]);
        out.extend(data);
        out
    }

    /// The strict reading of a BSEND data frame.
    pub fn decode(frame: &[u8]) -> Result<BsendUnit, DecodeError> {
        let [0x32, 0x07, 0x00, 0x00, r0, r1, p0, p1, d0, d1, rest @ ..] = frame else {
            return fail("not a USERDATA frame");
        };
        if val16(*p0, *p1) != 12 {
            return fail("parameter length");
        }
        let data_length = val16(*d0, *d1);
        if rest.len() != 12 + usize::from(data_length) {
            return fail("section lengths");
        }
        let [
            0x00,
            0x01,
            0x12,
            0x08,
            0x12,
            0x46,
            0x01,
            seq,
            du,
            last_byte,
            0x00,
            0x00,
            0xff,
            0x09,
            l0,
            l1,
            0x12,
            0x06,
            0x13,
            0x00,
            i0,
            i1,
            i2,
            i3,
            tail @ ..,
        ] = rest
        else {
            return fail("not a BSEND data frame");
        };
        if u32::from(val16(*l0, *l1)) + 4 != u32::from(data_length) {
            return fail("data length");
        }
        if *last_byte > 1 {
            return fail("last-unit flag");
        }
        let r_id = u32::from_be_bytes([*i0, *i1, *i2, *i3]);
        let (block_length, payload) = if *seq == 0 {
            let [b0, b1, payload @ ..] = tail else {
                return fail("first data unit without a block length");
            };
            (Some(val16(*b0, *b1)), payload)
        } else {
            (None, tail)
        };
        Ok(BsendUnit {
            pdu_ref: val16(*r0, *r1),
            sequence: *seq,
            du_ref: *du,
            last: *last_byte == 0,
            r_id,
            block_length,
            payload: payload.to_vec(),
        })
    }
}

/// A BSEND acknowledgement: the echoed PDU reference, the sequence number for the next
/// fragment, and the error code (0 for success).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    pub pdu_ref: u16,
    pub sequence: u8,
    pub error_code: u16,
}

impl Ack {
    /// `Partner._build_partner_ack`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0x32, 0x07, 0x00, 0x00];
        out.extend_from_slice(&be16(self.pdu_ref));
        out.extend_from_slice(&[
            0x00,
            0x0c,
            0x00,
            0x04,
            0x00,
            0x01,
            0x12,
            0x08,
            0x12,
            0x86,
            0x01,
            self.sequence,
            0x00,
            0x00,
        ]);
        out.extend_from_slice(&be16(self.error_code));
        out.extend_from_slice(&[0x0a, 0x00, 0x00, 0x00]);
        out
    }

    /// The strict reading of an acknowledgement.
    pub fn decode(frame: &[u8]) -> Result<Ack, DecodeError> {
        match frame {
            [
                0x32,
                0x07,
                0x00,
                0x00,
                r0,
                r1,
                0x00,
                0x0c,
                0x00,
                0x04,
                0x00,
                0x01,
                0x12,
                0x08,
                0x12,
                0x86,
                0x01,
                seq,
                0x00,
                0x00,
                e0,
                e1,
                0x0a,
                0x00,
                0x00,
                0x00,
            ] => Ok(Ack {
                pdu_ref: val16(*r0, *r1),
                sequence: *seq,
                error_code: val16(*e0, *e1),
            }),
            _ => fail("not a BSEND acknowledgement"),
        }
    }
}

/// One USEND frame: one to four data blocks for the partner's URCV with the same R-ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsendFrame {
    /// The S7 header's PDU reference; python-snap7 sends 0.
    pub pdu_ref: u16,
    pub r_id: u32,
    pub items: Vec<Vec<u8>>,
}

impl UsendFrame {
    /// `Partner._build_partner_data_pdu_u`.
    pub fn encode(&self) -> Vec<u8> {
        let mut data = vec![0xff, 0x02];
        data.extend_from_slice(&be16(self.items.len() as u16));
        for (i, x) in self.items.iter().enumerate() {
            data.extend_from_slice(&[0x00, 0x04]);
            data.extend_from_slice(&be16((x.len() * 8) as u16));
            data.extend_from_slice(x);
            if i + 1 < self.items.len() && x.len() % 2 == 1 {
                data.push(0x00);
            }
        }
        let mut out = vec![0x32, 0x07, 0x00, 0x00];
        out.extend_from_slice(&be16(self.pdu_ref));
        out.extend_from_slice(&be16(10));
        out.extend_from_slice(&be16(data.len() as u16));
        out.extend_from_slice(&[0x00, 0x01, 0x12, 0x06, 0x13, 0x00]);
        out.extend_from_slice(&self.r_id.to_be_bytes());
        out.extend(data);
        out
    }

    /// The strict reading of a USEND frame.
    pub fn decode(frame: &[u8]) -> Result<UsendFrame, DecodeError> {
        let [
            0x32,
            0x07,
            0x00,
            0x00,
            r0,
            r1,
            p0,
            p1,
            d0,
            d1,
            0x00,
            0x01,
            0x12,
            0x06,
            0x13,
            0x00,
            i0,
            i1,
            i2,
            i3,
            0xff,
            0x02,
            c0,
            c1,
            rest @ ..,
        ] = frame
        else {
            return fail("not a USEND frame");
        };
        if val16(*p0, *p1) != 10 {
            return fail("parameter length");
        }
        if rest.len() + 4 != usize::from(val16(*d0, *d1)) {
            return fail("data length");
        }
        let count = val16(*c0, *c1);
        if !(1..=4).contains(&count) {
            return fail("one to four data blocks");
        }
        let mut items = Vec::new();
        let mut r = rest;
        for n in (0..count).rev() {
            let [0x00, 0x04, l0, l1, tail @ ..] = r else {
                return fail("not a USEND data block");
            };
            let bits = val16(*l0, *l1);
            if !bits.is_multiple_of(8) {
                return fail("a length that is not whole bytes");
            }
            let len = usize::from(bits / 8);
            if tail.len() < len {
                return fail("data block too short");
            }
            let (x, after) = tail.split_at(len);
            items.push(x.to_vec());
            r = after;
            if n == 0 {
                if !r.is_empty() {
                    return fail("bytes after the last data block");
                }
            } else if len % 2 == 1 {
                let [0x00, after @ ..] = r else {
                    return fail("missing fill byte");
                };
                r = after;
            }
        }
        Ok(UsendFrame {
            pdu_ref: val16(*r0, *r1),
            r_id: u32::from_be_bytes([*i0, *i1, *i2, *i3]),
            items,
        })
    }
}

/// How `Partner.b_send` splits a block: whole when it fits `first` bytes, else `first`
/// bytes and then pieces of `rest` bytes.
pub fn chunks(first: usize, rest: usize, data: &[u8]) -> Vec<Vec<u8>> {
    if data.len() <= first {
        return vec![data.to_vec()];
    }
    let mut out = vec![data[..first].to_vec()];
    let mut tail = &data[first..];
    while tail.len() > rest && rest > 0 {
        out.push(tail[..rest].to_vec());
        tail = &tail[rest..];
    }
    out.push(tail.to_vec());
    out
}

/// The data units `b_send` sends for `data` with a negotiated PDU size `pdu`, when the
/// receiver acknowledges the first one with sequence number `sequence`.
pub fn bsend_units(
    pdu: usize,
    pdu_ref: u16,
    du_ref: u8,
    r_id: u32,
    sequence: u8,
    data: &[u8],
) -> Vec<BsendUnit> {
    let parts = chunks(pdu.saturating_sub(36), pdu.saturating_sub(34), data);
    let n = parts.len();
    parts
        .into_iter()
        .enumerate()
        .map(|(i, payload)| BsendUnit {
            pdu_ref,
            sequence: if i == 0 { 0 } else { sequence },
            du_ref,
            last: i + 1 == n,
            r_id,
            block_length: (i == 0).then_some(data.len() as u16),
            payload,
        })
        .collect()
}

/// `_next_bsend_param_sequence`: the counter plus one, modulo 256, never 0.
pub fn next_sequence(counter: u8) -> u8 {
    match counter.wrapping_add(1) {
        0 => 1,
        n => n,
    }
}

/// A frame the receive loop reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Bsend(BsendUnit),
    Usend(UsendFrame),
}

impl Frame {
    /// A strict BSEND data unit, else a strict USEND frame.
    pub fn decode(frame: &[u8]) -> Result<Frame, DecodeError> {
        BsendUnit::decode(frame)
            .map(Frame::Bsend)
            .or_else(|_| UsendFrame::decode(frame).map(Frame::Usend))
    }
}

/// What the receive loop ends with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A reassembled BSEND block.
    Block(Vec<u8>),
    Usend(UsendFrame),
    /// Nothing yet: wait for the next frame.
    Incomplete,
}

/// Why the receive loop gave up on a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvError(pub &'static str);

impl std::fmt::Display for RecvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for RecvError {}

/// The state of `Partner._b_recv_loop`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecvState {
    pub fragmented: bool,
    pub acc: Vec<u8>,
    /// The announced block length.
    pub total: usize,
    /// `bsend_param_sequence`.
    pub counter: u8,
    /// The acknowledgements to send: PDU reference and sequence number.
    pub acks: Vec<(u16, u8)>,
}

impl RecvState {
    pub fn new(counter: u8) -> RecvState {
        RecvState {
            counter,
            ..RecvState::default()
        }
    }

    /// Feed one frame. Returns `Some` with the outcome when the loop ends with it, `None`
    /// when it waits for another data unit; the acknowledgement to send is pushed onto
    /// `acks` first.
    pub fn step(&mut self, frame: Frame) -> Result<Option<Outcome>, RecvError> {
        let u = match frame {
            Frame::Usend(f) => {
                if self.fragmented {
                    return Err(RecvError(
                        "Received u_send data during a fragmented `bsend` reception",
                    ));
                }
                return Ok(Some(Outcome::Usend(f)));
            }
            Frame::Bsend(u) => u,
        };
        let first = u.sequence == 0;
        if first {
            self.counter = next_sequence(self.counter);
            self.total = usize::from(u.block_length.unwrap_or(0));
        }
        let seq = if first { self.counter } else { u.sequence };
        self.acks.push((u.pdu_ref, seq));
        if u.last {
            let received = if self.fragmented {
                let mut r = self.acc.clone();
                r.extend_from_slice(&u.payload);
                r
            } else {
                u.payload
            };
            if self.fragmented {
                if self.total != received.len() {
                    return Err(RecvError("Incorrect bsend-lenght"));
                }
                self.acc = received.clone();
            }
            if self.acc.len() > 65534 || received.len() > 65534 {
                return Err(RecvError("too long"));
            }
            if self.total < self.acc.len() {
                return Err(RecvError("longer than announced"));
            }
            Ok(Some(Outcome::Block(received)))
        } else {
            self.acc.extend_from_slice(&u.payload);
            if self.acc.len() > 65534 || u.payload.len() > 65534 {
                return Err(RecvError("too long"));
            }
            if self.total < self.acc.len() {
                return Err(RecvError("longer than announced"));
            }
            self.fragmented = true;
            Ok(None)
        }
    }

    /// Run the loop over frames until it ends; [`Outcome::Incomplete`] when they run out.
    pub fn run(&mut self, frames: impl IntoIterator<Item = Frame>) -> Result<Outcome, RecvError> {
        for f in frames {
            if let Some(outcome) = self.step(f)? {
                return Ok(outcome);
            }
        }
        Ok(Outcome::Incomplete)
    }
}
