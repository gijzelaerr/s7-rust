//! Partner (peer-to-peer) BSEND/BRCV and USEND/URCV frames, as python-snap7's
//! `snap7.partner` builds and reads them; a port of s7-lean's `Partner` and
//! `PartnerSequence`.
//!
//! BSEND data travels in USERDATA PDUs of function group 6. A block longer than one PDU is
//! split into data units, each acknowledged before the next is sent. USEND frames carry one
//! to four data blocks in one PDU, without acknowledgement. [`Partner`] runs both over an
//! ISO-on-TCP connection.

use std::net::TcpListener;
use std::time::Duration;

use crate::error::{DecodeError, Error};
use crate::s7;
use crate::transport::{IsoConnection, IsoSettings, Tsap};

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

/// Settings of a [`Partner`] connection, `PartnerOptions::new().port(1102)` for example.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PartnerOptions {
    /// The TCP port (102 on a PLC; python-snap7's `Partner` uses 1102).
    pub port: u16,
    pub local_tsap: u16,
    pub remote_tsap: u16,
    /// The PDU length proposed (active) or accepted at most (passive): 480.
    pub pdu_length: u16,
    /// The R-ID that BSEND and USEND frames carry.
    pub r_id: u32,
    pub connect_timeout: Duration,
    pub receive_timeout: Duration,
}

impl PartnerOptions {
    /// The defaults; every setter below changes one of them.
    pub fn new() -> Self {
        Self::default()
    }

    /// The TCP port (102).
    #[must_use]
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// The local TSAP (0x0100).
    #[must_use]
    pub fn local_tsap(mut self, local_tsap: u16) -> Self {
        self.local_tsap = local_tsap;
        self
    }

    /// The remote TSAP (0x0102).
    #[must_use]
    pub fn remote_tsap(mut self, remote_tsap: u16) -> Self {
        self.remote_tsap = remote_tsap;
        self
    }

    /// The PDU length proposed (active) or accepted at most (passive): 480.
    #[must_use]
    pub fn pdu_length(mut self, pdu_length: u16) -> Self {
        self.pdu_length = pdu_length;
        self
    }

    /// The R-ID that BSEND and USEND frames carry (0).
    #[must_use]
    pub fn r_id(mut self, r_id: u32) -> Self {
        self.r_id = r_id;
        self
    }

    /// How long to wait for the TCP connection and its handshake (5 s).
    #[must_use]
    pub fn connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// How long to wait for data or an acknowledgement (5 s).
    #[must_use]
    pub fn receive_timeout(mut self, receive_timeout: Duration) -> Self {
        self.receive_timeout = receive_timeout;
        self
    }
}

impl Default for PartnerOptions {
    fn default() -> Self {
        PartnerOptions {
            port: 102,
            local_tsap: 0x0100,
            remote_tsap: 0x0102,
            pdu_length: 480,
            r_id: 0,
            connect_timeout: Duration::from_secs(5),
            receive_timeout: Duration::from_secs(5),
        }
    }
}

/// What [`Partner::b_recv`] received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// A whole BSEND block.
    Block { r_id: u32, data: Vec<u8> },
    /// A USEND frame with one to four data blocks.
    Usend { r_id: u32, items: Vec<Vec<u8>> },
}

/// Byte and error counts, as python-snap7's `Partner.get_stats` reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PartnerStats {
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub send_errors: u64,
    pub recv_errors: u64,
}

/// A connected peer-to-peer partner, python-snap7's `Partner` without its background
/// threads: [`Partner::connect`] is the active side, [`Partner::accept`] the passive one.
///
/// ```no_run
/// use s7::partner::{Partner, PartnerOptions, Received};
///
/// let mut partner = Partner::connect("192.168.0.10", PartnerOptions::default())?;
/// partner.b_send(b"hello")?;
/// if let Received::Block { data, .. } = partner.b_recv()? {
///     println!("{data:02x?}");
/// }
/// # Ok::<(), s7::Error>(())
/// ```
#[derive(Debug)]
pub struct Partner {
    conn: IsoConnection,
    pdu_length: usize,
    r_id: u32,
    reference: u16,
    du_ref: u8,
    recv_sequence: u8,
    stats: PartnerStats,
}

fn protocol_error(message: impl Into<String>) -> Error {
    Error::Decode(DecodeError::field(0, message))
}

impl Partner {
    fn new(conn: IsoConnection, pdu_length: u16, r_id: u32) -> Partner {
        Partner {
            conn,
            pdu_length: usize::from(pdu_length),
            r_id,
            reference: 0,
            du_ref: 1,
            recv_sequence: 1,
            stats: PartnerStats::default(),
        }
    }

    /// Connect to a passive partner at `host` and negotiate the PDU length.
    pub fn connect(host: &str, options: PartnerOptions) -> Result<Partner, Error> {
        let settings = IsoSettings {
            local_tsap: options.local_tsap,
            remote_tsap: Tsap::Word(options.remote_tsap),
            connect_timeout: options.connect_timeout,
            receive_timeout: options.receive_timeout,
            ..IsoSettings::default()
        };
        let mut conn = IsoConnection::connect((host, options.port), &settings)?;
        let setup = s7::SetupCommunication {
            pdu_length: options.pdu_length,
            ..Default::default()
        };
        conn.send(&s7::encode_setup_communication(1, &setup)?)?;
        let reply = s7::decode_response(&conn.receive()?)?;
        let negotiated = s7::decode_setup_communication(1, &reply)?;
        let mut partner = Partner::new(conn, negotiated.pdu_length, options.r_id);
        partner.reference = 1;
        Ok(partner)
    }

    /// Wait on `listener` for an active partner, answer its connection request and its
    /// setup communication with at most `options.pdu_length`.
    pub fn accept(listener: &TcpListener, options: PartnerOptions) -> Result<Partner, Error> {
        let (stream, _) = listener.accept().map_err(Error::Io)?;
        let mut conn = IsoConnection::accept(stream, options.receive_timeout)?;
        let job = s7::decode_job(&conn.receive()?)?;
        let requested = match job.parameters[..] {
            [0xf0, _, _, _, _, _, h, l, ..] => u16::from_be_bytes([h, l]),
            _ => return Err(protocol_error("expected a setup-communication job")),
        };
        let negotiated = requested.min(options.pdu_length);
        let setup = s7::SetupCommunication {
            pdu_length: negotiated,
            ..Default::default()
        };
        conn.send(&s7::encode_ack_data(
            job.reference,
            &setup.parameters(),
            &[],
        )?)?;
        Ok(Partner::new(conn, negotiated, options.r_id))
    }

    /// The negotiated PDU length.
    pub fn pdu_length(&self) -> usize {
        self.pdu_length
    }

    /// The R-ID that [`Partner::b_send`] and [`Partner::u_send`] send.
    pub fn r_id(&self) -> u32 {
        self.r_id
    }

    pub fn set_r_id(&mut self, r_id: u32) {
        self.r_id = r_id;
    }

    pub fn stats(&self) -> PartnerStats {
        self.stats
    }

    pub fn set_receive_timeout(&mut self, timeout: Duration) -> Result<(), Error> {
        self.conn.set_receive_timeout(timeout)
    }

    fn next_reference(&mut self) -> u16 {
        self.reference = self.reference.wrapping_add(1);
        if self.reference == 0 {
            self.reference = 1;
        }
        self.reference
    }

    fn receive_ack(&mut self) -> Result<Ack, Error> {
        // python-snap7 reads one more PDU when the first is not an acknowledgement.
        let mut last = None;
        for _ in 0..2 {
            match Ack::decode(&self.conn.receive()?) {
                Ok(ack) => return Ok(ack),
                Err(e) => last = Some(e),
            }
        }
        Err(Error::Decode(last.unwrap_or_else(|| {
            DecodeError::field(0, "not a BSEND acknowledgement")
        })))
    }

    /// Send `data` (at most 65534 bytes) to the partner's BRCV, split into acknowledged
    /// data units as `Partner.b_send` does.
    pub fn b_send(&mut self, data: &[u8]) -> Result<(), Error> {
        if data.len() > 65534 {
            self.stats.send_errors += 1;
            return Err(Error::InvalidArgument(
                "B_send data too long (>65534 bytes)".into(),
            ));
        }
        let result = self.send_units(data);
        match &result {
            Ok(()) => self.stats.bytes_sent += data.len() as u64,
            Err(_) => self.stats.send_errors += 1,
        }
        result
    }

    fn send_units(&mut self, data: &[u8]) -> Result<(), Error> {
        self.du_ref = next_sequence(self.du_ref);
        let parts = chunks(
            self.pdu_length.saturating_sub(36),
            self.pdu_length.saturating_sub(34),
            data,
        );
        let n = parts.len();
        let mut sequence = 0;
        for (i, payload) in parts.into_iter().enumerate() {
            let unit = BsendUnit {
                pdu_ref: self.next_reference(),
                sequence,
                du_ref: self.du_ref,
                last: i + 1 == n,
                r_id: self.r_id,
                block_length: (i == 0).then_some(data.len() as u16),
                payload,
            };
            self.conn.send(&unit.encode())?;
            let ack = self.receive_ack()?;
            if ack.error_code != 0 {
                return Err(protocol_error(format!(
                    "Partner ACK error: {:#06x}",
                    ack.error_code
                )));
            }
            if ack.pdu_ref != unit.pdu_ref {
                return Err(protocol_error(
                    "Send failed: received wrong pdu-referenze-number",
                ));
            }
            sequence = ack.sequence;
        }
        Ok(())
    }

    /// Send one to four data blocks to the partner's URCV in one unacknowledged frame, as
    /// `Partner.u_send` does; they must fit one PDU.
    pub fn u_send(&mut self, items: &[&[u8]]) -> Result<(), Error> {
        if items.is_empty() || items.len() > 4 {
            self.stats.send_errors += 1;
            return Err(Error::InvalidArgument(
                "incorrect number of data blocks".into(),
            ));
        }
        let size: usize = items
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let n = if i == 0 { x.len() } else { x.len() + 4 };
                n + n % 2
            })
            .sum();
        if size > self.pdu_length.saturating_sub(28) {
            self.stats.send_errors += 1;
            return Err(Error::InvalidArgument(
                "U_send data too long, does not fit into one PDU".into(),
            ));
        }
        let frame = UsendFrame {
            pdu_ref: 0,
            r_id: self.r_id,
            items: items.iter().map(|x| x.to_vec()).collect(),
        };
        match self.conn.send(&frame.encode()) {
            Ok(()) => {
                self.stats.bytes_sent += items.iter().map(|x| x.len() as u64).sum::<u64>();
                Ok(())
            }
            Err(e) => {
                self.stats.send_errors += 1;
                Err(e)
            }
        }
    }

    /// Receive one BSEND block, acknowledging each data unit, or one USEND frame, as
    /// `Partner.b_recv` does. [`Error::Timeout`] when nothing arrives within the receive
    /// timeout.
    pub fn b_recv(&mut self) -> Result<Received, Error> {
        let result = self.receive_loop();
        match &result {
            Ok(Received::Block { data, .. }) => self.stats.bytes_recv += data.len() as u64,
            Ok(Received::Usend { items, .. }) => {
                self.stats.bytes_recv += items.iter().map(|x| x.len() as u64).sum::<u64>()
            }
            Err(Error::Timeout) => {}
            Err(_) => self.stats.recv_errors += 1,
        }
        result
    }

    fn receive_loop(&mut self) -> Result<Received, Error> {
        let mut state = RecvState::new(self.recv_sequence);
        loop {
            let pdu = match self.conn.receive() {
                // the units so far are acknowledged, so the partner does not send them again
                Err(Error::Timeout) if state.fragmented => {
                    return Err(Error::Connection("timeout in the middle of a block".into()));
                }
                other => other?,
            };
            let frame = Frame::decode(&pdu)?;
            let r_id = match &frame {
                Frame::Bsend(u) => u.r_id,
                Frame::Usend(f) => f.r_id,
            };
            let outcome = state
                .step(frame)
                .map_err(|e| protocol_error(e.to_string()))?;
            self.recv_sequence = state.counter;
            for (pdu_ref, sequence) in std::mem::take(&mut state.acks) {
                let ack = Ack {
                    pdu_ref,
                    sequence,
                    error_code: 0,
                };
                self.conn.send(&ack.encode())?;
            }
            match outcome {
                None | Some(Outcome::Incomplete) => {}
                Some(Outcome::Block(data)) => return Ok(Received::Block { r_id, data }),
                Some(Outcome::Usend(f)) => {
                    return Ok(Received::Usend {
                        r_id,
                        items: f.items,
                    });
                }
            }
        }
    }

    /// Close the connection.
    pub fn close(self) {
        self.conn.close();
    }
}
