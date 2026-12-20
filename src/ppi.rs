//! S7-200 over the PPI serial bus, as python-snap7's `snap7.ppi` does it; a port of s7-lean's
//! `Ppi` and `PpiExchange`.
//!
//! PPI frames S7 PDUs in the PROFIBUS FDL telegrams SD1, SD2 and SD3 and the short
//! acknowledgement SC. [`PpiTransport`] runs the request, acknowledgement and polling
//! exchange over any byte port (`Read + Write`), for example a serial port opened at 9600
//! baud, 8 data bits, even parity and one stop bit with a read timeout; a read that returns no
//! bytes counts as a timeout. [`PpiClient`] reads and writes S7-200 memory through it.

use std::io::{Read, Write};

use crate::error::{DecodeError, Error};
use crate::s7::{self, SetupCommunication};

/// SC, the one-byte short acknowledgement.
pub const SC: u8 = 0xe5;
/// SD1, a fixed-length frame without data.
pub const SD1: u8 = 0x10;
/// SD2, a variable-length frame carrying an S7 PDU.
pub const SD2: u8 = 0x68;
/// SD3, a frame with exactly eight data bytes.
pub const SD3: u8 = 0xa2;
const END: u8 = 0x16;

/// A decoded PPI frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Sc,
    Sd1 {
        destination: u8,
        source: u8,
        control: u8,
    },
    Sd2 {
        destination: u8,
        source: u8,
        control: u8,
        payload: Vec<u8>,
    },
    Sd3 {
        destination: u8,
        source: u8,
        control: u8,
        payload: Vec<u8>,
    },
}

/// Why a frame could not be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameError(pub &'static str);

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for FrameError {}

/// `_checksum`: the sum of the body bytes modulo 256.
pub fn checksum(body: &[u8]) -> u8 {
    body.iter().fold(0u8, |a, &b| a.wrapping_add(b))
}

fn valid_station(a: u32) -> bool {
    a <= 126
}

fn stations(destination: u32, source: u32, control: u32) -> Result<(), FrameError> {
    if !(valid_station(destination) && valid_station(source)) {
        return Err(FrameError("PPI station address must be between 0 and 126"));
    }
    if control >= 256 {
        return Err(FrameError("bytes must be in range(0, 256)"));
    }
    Ok(())
}

fn body(destination: u32, source: u32, control: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![destination as u8, source as u8, control as u8];
    b.extend_from_slice(payload);
    b
}

/// `encode_sd1`.
pub fn encode_sd1(destination: u32, source: u32, control: u32) -> Result<Vec<u8>, FrameError> {
    stations(destination, source, control)?;
    let b = body(destination, source, control, &[]);
    let mut out = vec![SD1];
    out.extend_from_slice(&b);
    out.extend_from_slice(&[checksum(&b), END]);
    Ok(out)
}

/// `encode_sd2`: the body (addresses, control byte and payload) is at most 249 bytes.
pub fn encode_sd2(
    destination: u32,
    source: u32,
    control: u32,
    payload: &[u8],
) -> Result<Vec<u8>, FrameError> {
    stations(destination, source, control)?;
    if payload.len() + 3 > 249 {
        return Err(FrameError("SD2 body exceeds the 249-byte limit"));
    }
    let b = body(destination, source, control, payload);
    let le = b.len() as u8;
    let mut out = vec![SD2, le, le, SD2];
    out.extend_from_slice(&b);
    out.extend_from_slice(&[checksum(&b), END]);
    Ok(out)
}

/// `encode_sd3`: exactly eight payload bytes.
pub fn encode_sd3(
    destination: u32,
    source: u32,
    control: u32,
    payload: &[u8],
) -> Result<Vec<u8>, FrameError> {
    if !(valid_station(destination) && valid_station(source)) {
        return Err(FrameError("PPI station address must be between 0 and 126"));
    }
    if payload.len() != 8 {
        return Err(FrameError("SD3 payload must contain exactly 8 bytes"));
    }
    stations(destination, source, control)?;
    let b = body(destination, source, control, payload);
    let mut out = vec![SD3];
    out.extend_from_slice(&b);
    out.extend_from_slice(&[checksum(&b), END]);
    Ok(out)
}

fn fail<T>(why: &'static str) -> Result<T, DecodeError> {
    Err(DecodeError::field(0, why))
}

fn finish(rest: &[u8], body_len: Option<usize>, sd: u8) -> Result<Frame, DecodeError> {
    let Some((tail, b)) = rest.len().checked_sub(2).map(|n| (&rest[n..], &rest[..n])) else {
        return fail("PPI frame is too short");
    };
    if let Some(n) = body_len
        && b.len() != n
    {
        return fail("PPI frame length mismatch");
    }
    if tail[1] != END {
        return fail("Invalid PPI end delimiter");
    }
    if tail[0] != checksum(b) {
        return fail("Invalid PPI frame checksum");
    }
    let [destination, source, control, payload @ ..] = b else {
        return fail("PPI frame body is too short");
    };
    let (destination, source, control) = (*destination, *source, *control);
    Ok(match sd {
        SD1 => Frame::Sd1 {
            destination,
            source,
            control,
        },
        SD2 => Frame::Sd2 {
            destination,
            source,
            control,
            payload: payload.to_vec(),
        },
        _ => Frame::Sd3 {
            destination,
            source,
            control,
            payload: payload.to_vec(),
        },
    })
}

/// `decode_frame`, check for check: delimiters, lengths and the checksum. Station
/// addresses are not checked.
pub fn decode_frame(data: &[u8]) -> Result<Frame, DecodeError> {
    let [t, rest @ ..] = data else {
        return fail("Empty PPI frame");
    };
    match *t {
        SC => {
            if rest.is_empty() {
                Ok(Frame::Sc)
            } else {
                fail("SC acknowledgement must be exactly one byte")
            }
        }
        SD1 => finish(rest, Some(3), SD1),
        SD2 => {
            let [l1, l2, t2, tail @ ..] = rest else {
                return fail("SD2 frame is too short");
            };
            if l1 != l2 || *t2 != SD2 {
                return fail("Invalid SD2 repeated length or delimiter");
            }
            finish(tail, Some(usize::from(*l1)), SD2)
        }
        SD3 => finish(rest, Some(11), SD3),
        _ => fail("Unknown PPI start delimiter"),
    }
}

/// Why reading a frame failed: the port ran dry, or the bytes are not a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    Timeout,
    Protocol,
}

fn read_exact(port: &mut impl Read, n: usize) -> Result<Vec<u8>, ReadError> {
    let mut data = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match port.read(&mut data[got..]) {
            Ok(0) | Err(_) => return Err(ReadError::Timeout),
            Ok(k) => got += k,
        }
    }
    Ok(data)
}

/// `PPITransport._read_frame`: read the delimiter, then as many bytes as that frame type
/// needs, and decode them.
pub fn read_frame(port: &mut impl Read) -> Result<Frame, ReadError> {
    let start = read_exact(port, 1)?;
    let mut frame = start.clone();
    match start[0] {
        SC => return Ok(Frame::Sc),
        SD1 => frame.extend(read_exact(port, 5)?),
        SD2 => {
            let prefix = read_exact(port, 3)?;
            if prefix[0] != prefix[1] || prefix[2] != SD2 {
                return Err(ReadError::Protocol);
            }
            frame.extend_from_slice(&prefix);
            frame.extend(read_exact(port, usize::from(prefix[0]) + 2)?);
        }
        SD3 => frame.extend(read_exact(port, 13)?),
        _ => return Err(ReadError::Protocol),
    }
    decode_frame(&frame).map_err(|_| ReadError::Protocol)
}

/// Why an exchange failed: the port (`S7ConnectionError`), a frame (`S7ProtocolError`), or a
/// PDU too long for one frame (`ValueError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeError {
    Connection,
    Protocol,
    Value,
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ExchangeError::Connection => "PPI response was not available",
            ExchangeError::Protocol => "unexpected PPI frame",
            ExchangeError::Value => "PDU too long for one PPI frame",
        })
    }
}

impl std::error::Error for ExchangeError {}

/// The stations and retries of a PPI link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    /// The S7-200's station address (default 2).
    pub station: u32,
    /// This master's station address (default 0).
    pub local_station: u32,
    /// Request attempts (at least 1; default 3); the poll window is twice as many reads.
    pub retries: u32,
}

impl Default for Link {
    fn default() -> Self {
        Link {
            station: 2,
            local_station: 0,
            retries: 3,
        }
    }
}

/// `PPITransport`: one S7-200 station on a byte port.
pub struct PpiTransport<P: Read + Write> {
    port: P,
    link: Link,
}

impl<P: Read + Write> PpiTransport<P> {
    pub fn new(port: P, link: Link) -> PpiTransport<P> {
        PpiTransport { port, link }
    }

    /// The port.
    pub fn port(&mut self) -> &mut P {
        &mut self.port
    }

    /// Give the port back.
    pub fn into_port(self) -> P {
        self.port
    }

    fn write_frame(&mut self, frame: &[u8]) -> Result<(), ExchangeError> {
        self.port
            .write_all(frame)
            .and_then(|()| self.port.flush())
            .map_err(|_| ExchangeError::Connection)
    }

    fn poll(&mut self, control: u8) -> Result<(), ExchangeError> {
        let l = self.link;
        let frame = encode_sd1(l.station, l.local_station, u32::from(control))
            .map_err(|_| ExchangeError::Value)?;
        self.write_frame(&frame)
    }

    /// `PPITransport.exchange`: send `pdu` in an SD2 frame, wait for the SC acknowledgement
    /// (sending the request again after a read error), then poll until the station answers
    /// with its reply PDU.
    pub fn exchange(&mut self, pdu: &[u8]) -> Result<Vec<u8>, ExchangeError> {
        let l = self.link;
        let request =
            encode_sd2(l.station, l.local_station, 0x6c, pdu).map_err(|_| ExchangeError::Value)?;
        for attempt in 0..l.retries {
            self.write_frame(&request)?;
            match read_frame(&mut self.port) {
                Err(e) => {
                    if attempt + 1 == l.retries {
                        return Err(match e {
                            ReadError::Timeout => ExchangeError::Connection,
                            ReadError::Protocol => ExchangeError::Protocol,
                        });
                    }
                }
                Ok(Frame::Sc) => break,
                Ok(_) => return Err(ExchangeError::Protocol),
            }
        }
        let mut control = 0x5c;
        self.poll(control)?;
        for _ in 0..2 * l.retries {
            match read_frame(&mut self.port) {
                Err(ReadError::Protocol) => continue,
                Err(ReadError::Timeout) => return Err(ExchangeError::Connection),
                Ok(Frame::Sc) => {
                    control = if control == 0x5c { 0x7c } else { 0x5c };
                    self.poll(control)?;
                }
                Ok(Frame::Sd2 {
                    destination,
                    source,
                    payload,
                    ..
                }) => {
                    return if u32::from(destination) == l.local_station
                        && u32::from(source) == l.station
                    {
                        Ok(payload)
                    } else {
                        Err(ExchangeError::Protocol)
                    };
                }
                Ok(_) => return Err(ExchangeError::Protocol),
            }
        }
        Err(ExchangeError::Connection)
    }
}

/// An S7-200 memory area (`PPIArea`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PpiArea {
    S,
    Sm,
    Ai,
    Aq,
    I,
    Q,
    M,
    V,
    C,
    T,
}

impl PpiArea {
    /// `_area_spec`: the wire area, DB number and word length.
    fn spec(self) -> (u8, u16, u8) {
        match self {
            PpiArea::V => (0x84, 1, 0x02),
            PpiArea::Ai => (0x06, 0, 0x04),
            PpiArea::Aq => (0x07, 0, 0x04),
            PpiArea::C => (0x1e, 0, 0x1e),
            PpiArea::T => (0x1f, 0, 0x1f),
            PpiArea::S => (0x03, 0, 0x02),
            PpiArea::Sm => (0x05, 0, 0x02),
            PpiArea::I => (0x81, 0, 0x02),
            PpiArea::Q => (0x82, 0, 0x02),
            PpiArea::M => (0x83, 0, 0x02),
        }
    }

    /// Bytes per item: 2 for AI, AQ, C and T, else 1.
    pub fn item_size(self) -> usize {
        if self.spec().2 == 0x02 { 1 } else { 2 }
    }
}

fn element_addressed(word_len: u8) -> bool {
    word_len == 0x1e || word_len == 0x1f
}

fn start_fits(start: u64, count: u64, word_len: u8, item_size: u64) -> bool {
    if element_addressed(word_len) {
        (start + count).saturating_sub(1) <= 0xff_ffff
    } else {
        start <= 0x1f_ffff && (start + count * item_size).saturating_sub(1) <= 0x1f_ffff
    }
}

fn address_spec(area: PpiArea, start: u64, count: u64) -> Vec<u8> {
    let (code, db, word_len) = area.spec();
    let address = if element_addressed(word_len) {
        start
    } else {
        start * 8
    };
    let mut v = vec![0x0a, 0x10, word_len];
    v.extend_from_slice(&(count as u16).to_be_bytes());
    v.extend_from_slice(&db.to_be_bytes());
    v.extend_from_slice(&[
        code,
        (address >> 16) as u8,
        (address >> 8) as u8,
        address as u8,
    ]);
    v
}

/// Why a request was refused before sending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestError(pub &'static str);

/// `PPIClient.read_area`'s request for `count` items, with PDU reference `reference`.
pub fn read_request(
    reference: u16,
    area: PpiArea,
    start: u64,
    count: u64,
    pdu: usize,
) -> Result<Vec<u8>, RequestError> {
    let word_len = area.spec().2;
    let size = area.item_size() as u64;
    if count < 1 {
        return Err(RequestError("count must be at least 1"));
    }
    if count * size + 18 > pdu as u64 {
        return Err(RequestError("PPI read exceeds the negotiated PDU size"));
    }
    if !start_fits(start, count, word_len, size) {
        return Err(RequestError("start out of range"));
    }
    let mut v = vec![0x32, 0x01, 0x00, 0x00];
    v.extend_from_slice(&reference.to_be_bytes());
    v.extend_from_slice(&[0x00, 0x0e, 0x00, 0x00, 0x04, 0x01, 0x12]);
    v.extend(address_spec(area, start, count));
    Ok(v)
}

/// `PPIClient.write_area`'s request writing `data`, with PDU reference `reference`.
pub fn write_request(
    reference: u16,
    area: PpiArea,
    start: u64,
    data: &[u8],
    pdu: usize,
) -> Result<Vec<u8>, RequestError> {
    let word_len = area.spec().2;
    let size = area.item_size();
    if data.is_empty() || !data.len().is_multiple_of(size) {
        return Err(RequestError(
            "data length must be a non-zero multiple of the item size",
        ));
    }
    if data.len() + 35 > pdu {
        return Err(RequestError("PPI write exceeds the negotiated PDU size"));
    }
    let count = (data.len() / size) as u64;
    if !start_fits(start, count, word_len, size as u64) {
        return Err(RequestError("start out of range"));
    }
    let mut v = vec![0x32, 0x01, 0x00, 0x00];
    v.extend_from_slice(&reference.to_be_bytes());
    v.extend_from_slice(&[0x00, 0x0e]);
    v.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    v.extend_from_slice(&[0x05, 0x01, 0x12]);
    v.extend(address_spec(area, start, count));
    v.extend_from_slice(&[0x00, 0x04]);
    v.extend_from_slice(&((data.len() * 8) as u16).to_be_bytes());
    v.extend_from_slice(data);
    Ok(v)
}

/// `PPIClient`: an S7-200 client over PPI.
pub struct PpiClient<P: Read + Write> {
    transport: PpiTransport<P>,
    reference: u16,
    pdu_length: usize,
}

fn exchange_error(e: ExchangeError) -> Error {
    match e {
        ExchangeError::Connection => Error::Connection(e.to_string()),
        ExchangeError::Protocol => Error::Decode(DecodeError::field(0, e.to_string())),
        ExchangeError::Value => Error::InvalidArgument(e.to_string()),
    }
}

impl<P: Read + Write> PpiClient<P> {
    /// Negotiate the S7 PDU length (at most 246, what one SD2 frame holds).
    pub fn connect(port: P, link: Link) -> Result<PpiClient<P>, Error> {
        let mut c = PpiClient {
            transport: PpiTransport::new(port, link),
            reference: 0,
            pdu_length: 240,
        };
        let reference = c.next_reference();
        let request = s7::encode_setup_communication(
            reference,
            &SetupCommunication {
                pdu_length: 240,
                ..SetupCommunication::default()
            },
        )?;
        let response = c.exchange(&request)?;
        let setup = s7::decode_setup_communication(reference, &response)?;
        c.pdu_length = usize::from(setup.pdu_length).min(246);
        Ok(c)
    }

    /// The negotiated PDU length.
    pub fn pdu_length(&self) -> usize {
        self.pdu_length
    }

    /// The transport.
    pub fn transport(&mut self) -> &mut PpiTransport<P> {
        &mut self.transport
    }

    fn next_reference(&mut self) -> u16 {
        self.reference = self.reference.wrapping_add(1);
        if self.reference == 0 {
            self.reference = 1;
        }
        self.reference
    }

    fn exchange(&mut self, request: &[u8]) -> Result<s7::Response, Error> {
        let reply = self.transport.exchange(request).map_err(exchange_error)?;
        Ok(s7::decode_response(&reply)?)
    }

    /// Read `count` items: bytes for S, SM, I, Q, M and V, 16-bit words for AI, AQ, C and T.
    pub fn read_area(&mut self, area: PpiArea, start: u64, count: u64) -> Result<Vec<u8>, Error> {
        let reference = self.next_reference();
        let request = read_request(reference, area, start, count, self.pdu_length)
            .map_err(|e| Error::InvalidArgument(e.0.to_string()))?;
        let response = self.exchange(&request)?;
        s7::validate_response(&response, reference, s7::READ_FUNCTION)?;
        if response.parameters != [s7::READ_FUNCTION, 1] {
            return Err(DecodeError::field(12, "expected one read response item").into());
        }
        let expected = count as usize * area.item_size();
        let [code, transport, l0, l1, data @ ..] = response.data.as_slice() else {
            return Err(DecodeError::field(14, "short read response").into());
        };
        if *code != 0xff {
            return Err(
                DecodeError::remote(14, format!("read item failed with code {code}")).into(),
            );
        }
        let declared = usize::from(u16::from_be_bytes([*l0, *l1]));
        let declared_ok = match transport {
            0x04 | 0x05 => declared == expected * 8,
            0x03 | 0x06 | 0x07 | 0x09 => declared == expected,
            _ => false,
        };
        if data.len() != expected || !declared_ok {
            return Err(DecodeError::field(16, "read response size mismatch").into());
        }
        Ok(data.to_vec())
    }

    /// Write `data` (a whole number of items).
    pub fn write_area(&mut self, area: PpiArea, start: u64, data: &[u8]) -> Result<(), Error> {
        let reference = self.next_reference();
        let request = write_request(reference, area, start, data, self.pdu_length)
            .map_err(|e| Error::InvalidArgument(e.0.to_string()))?;
        let response = self.exchange(&request)?;
        Ok(s7::decode_area_write(reference, &response)?)
    }

    /// Read bytes of V memory (DB 1 on the wire).
    pub fn v_read(&mut self, start: u64, size: u64) -> Result<Vec<u8>, Error> {
        self.read_area(PpiArea::V, start, size)
    }

    /// Write bytes of V memory.
    pub fn v_write(&mut self, start: u64, data: &[u8]) -> Result<(), Error> {
        self.write_area(PpiArea::V, start, data)
    }
}
