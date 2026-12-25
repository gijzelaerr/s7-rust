//! ISO on TCP (RFC 1006): TPKT framing and the COTP (ISO 8073 class 0) connection.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::error::Error;
use crate::routing::{self, Target};

pub const COTP_CR: u8 = 0xe0;
pub const COTP_CC: u8 = 0xd0;
pub const COTP_DR: u8 = 0x80;
pub const COTP_DT: u8 = 0xf0;
/// The most bytes [`IsoConnection::receive`] reassembles into one PDU.
const MAX_REASSEMBLED: usize = 1 << 20;
const RECEIVE_BUFFER: usize = 8192;
const PARAM_TPDU_SIZE: u8 = 0xc0;
const PARAM_CALLING_TSAP: u8 = 0xc1;
const PARAM_CALLED_TSAP: u8 = 0xc2;

/// A transport service access point: the usual two bytes, or a longer name such as `SIMATIC-ROOT-HMI`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tsap {
    Word(u16),
    Bytes(Vec<u8>),
}

impl Tsap {
    fn bytes(&self) -> Vec<u8> {
        match self {
            Tsap::Word(w) => w.to_be_bytes().to_vec(),
            Tsap::Bytes(b) => b.clone(),
        }
    }
}

/// The longest remote TSAP a connection request (at most 254 bytes after its length) can hold.
const MAX_TSAP: usize = 239;

/// Wrap a payload in a TPKT header (version 3).
pub fn encode_tpkt(payload: &[u8]) -> Result<Vec<u8>, Error> {
    let length = payload.len() + 4;
    if !(7..=65535).contains(&length) {
        return Err(Error::Connection(
            "invalid TPKT length: expected 7..65535 bytes".into(),
        ));
    }
    let mut out = vec![3, 0];
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// A COTP data TPDU carrying one complete S7 PDU (EOT set, number 0).
pub fn encode_cotp_data(pdu: &[u8]) -> Vec<u8> {
    let mut out = vec![2, COTP_DT, 0x80];
    out.extend_from_slice(pdu);
    out
}

/// The connection request as python-snap7 builds it.
pub fn encode_connection_request(
    source_reference: u16,
    local_tsap: u16,
    remote_tsap: &Tsap,
    tpdu_size_exponent: u8,
    route: Option<&Target>,
) -> Vec<u8> {
    if let Some(target) = route {
        return routing::encode_routed_connection_request(
            source_reference,
            local_tsap,
            target,
            tpdu_size_exponent,
        );
    }
    let remote = remote_tsap.bytes();
    let mut params = vec![PARAM_CALLING_TSAP, 2];
    params.extend_from_slice(&local_tsap.to_be_bytes());
    params.push(PARAM_CALLED_TSAP);
    params.push(remote.len() as u8);
    params.extend_from_slice(&remote);
    params.extend_from_slice(&[PARAM_TPDU_SIZE, 1, tpdu_size_exponent]);
    let mut out = vec![(6 + params.len()) as u8, COTP_CR, 0, 0];
    out.extend_from_slice(&source_reference.to_be_bytes());
    out.push(0);
    out.extend(params);
    out
}

/// What a connection confirm says: the peer's reference and the TPDU size, if it names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionConfirm {
    pub peer_reference: u16,
    pub tpdu_size: Option<usize>,
}

/// Decode a connection confirm (the COTP bytes after TPKT).
pub fn decode_connection_confirm(data: &[u8]) -> Result<ConnectionConfirm, Error> {
    if data.len() < 7 {
        return Err(Error::Connection("invalid COTP CC: too short".into()));
    }
    if data[1] != COTP_CC {
        return Err(Error::Connection(format!(
            "expected COTP CC, got {:#04x}",
            data[1]
        )));
    }
    let peer_reference = u16::from_be_bytes([data[4], data[5]]);
    let mut tpdu_size = None;
    let params = &data[7..];
    let mut offset = 0;
    while offset + 2 <= params.len() {
        let (code, len) = (params[offset], params[offset + 1] as usize);
        if offset + 2 + len > params.len() {
            break;
        }
        let value = &params[offset + 2..offset + 2 + len];
        if code == PARAM_TPDU_SIZE {
            if len == 1 && (7..=13).contains(&value[0]) {
                tpdu_size = Some(1usize << value[0]);
            } else if len == 2 {
                let raw = u16::from_be_bytes([value[0], value[1]]) as usize;
                if (128..=8192).contains(&raw) {
                    tpdu_size = Some(raw);
                }
            }
        }
        offset += 2 + len;
    }
    Ok(ConnectionConfirm {
        peer_reference,
        tpdu_size,
    })
}

/// Decode a COTP data TPDU and return its user data (class 0: TPDU number 0). The user data is a
/// whole PDU only when the EOT bit (0x80 of the third byte) is set.
pub fn decode_cotp_data(data: &[u8]) -> Result<&[u8], Error> {
    if data.len() < 3 {
        return Err(Error::Connection("invalid COTP DT: too short".into()));
    }
    if data[0] != 2 {
        return Err(Error::Connection("invalid COTP DT header length".into()));
    }
    if data[2] & 0x7f != 0 {
        return Err(Error::Connection("invalid class 0 COTP TPDU number".into()));
    }
    if data[1] != COTP_DT {
        return Err(Error::Connection(format!(
            "expected COTP DT, got {:#04x}",
            data[1]
        )));
    }
    Ok(&data[3..])
}

/// Settings of an ISO-on-TCP connection.
#[derive(Debug, Clone)]
pub struct IsoSettings {
    pub local_tsap: u16,
    pub remote_tsap: Tsap,
    /// TPDU size exponent proposed in the CR (10 = 1024 bytes).
    pub tpdu_size_exponent: u8,
    pub connect_timeout: Duration,
    pub receive_timeout: Duration,
    pub route: Option<Target>,
}

impl Default for IsoSettings {
    fn default() -> Self {
        IsoSettings {
            local_tsap: 0x0100,
            remote_tsap: Tsap::Word(0x0102),
            tpdu_size_exponent: 0x0a,
            connect_timeout: Duration::from_secs(5),
            receive_timeout: Duration::from_secs(5),
            route: None,
        }
    }
}

/// An open ISO-on-TCP connection.
#[derive(Debug)]
pub struct IsoConnection {
    stream: TcpStream,
    /// What was received beyond the frame being read; `consumed` bytes of it are used.
    buffer: Vec<u8>,
    consumed: usize,
    /// How long a whole PDU may take.
    receive_timeout: Duration,
    pub peer_reference: u16,
    pub tpdu_size: usize,
}

fn io_error(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::Timeout,
        io::ErrorKind::UnexpectedEof => Error::Connection("connection closed by peer".into()),
        _ => Error::Io(e),
    }
}

impl IsoConnection {
    /// Open TCP to `address` and run the COTP connection handshake.
    pub fn connect<A: ToSocketAddrs>(
        address: A,
        settings: &IsoSettings,
    ) -> Result<IsoConnection, Error> {
        let mut last = None;
        let mut stream = None;
        for addr in address.to_socket_addrs().map_err(Error::Io)? {
            match TcpStream::connect_timeout(&addr, settings.connect_timeout) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let stream = match (stream, last) {
            (Some(s), _) => s,
            (None, Some(e)) => {
                return Err(Error::Connection(format!("TCP connection failed: {e}")));
            }
            (None, None) => return Err(Error::Connection("address resolved to nothing".into())),
        };
        stream.set_nodelay(true).map_err(Error::Io)?;
        stream
            .set_read_timeout(Some(settings.connect_timeout))
            .map_err(Error::Io)?;
        stream
            .set_write_timeout(Some(settings.connect_timeout))
            .map_err(Error::Io)?;
        let mut conn = IsoConnection {
            stream,
            buffer: Vec::new(),
            consumed: 0,
            receive_timeout: settings.connect_timeout,
            peer_reference: 0,
            tpdu_size: 1 << settings.tpdu_size_exponent,
        };
        if let Tsap::Bytes(b) = &settings.remote_tsap
            && b.len() > MAX_TSAP
        {
            return Err(Error::InvalidArgument(format!(
                "remote TSAP of {} bytes, at most {MAX_TSAP} fit",
                b.len()
            )));
        }
        let cr = encode_connection_request(
            1,
            settings.local_tsap,
            &settings.remote_tsap,
            settings.tpdu_size_exponent,
            settings.route.as_ref(),
        );
        conn.write_all(&encode_tpkt(&cr)?)?;
        let cc = conn.read_tpkt()?;
        let confirm = decode_connection_confirm(&cc)?;
        conn.peer_reference = confirm.peer_reference;
        if let Some(size) = confirm.tpdu_size {
            conn.tpdu_size = size;
        }
        conn.set_receive_timeout(settings.receive_timeout)?;
        Ok(conn)
    }

    /// Answer the COTP connection request a peer sends on an accepted `stream` (the passive
    /// side), as python-snap7's `Partner._handle_cotp_cr` does: the confirmation echoes the
    /// peer's source reference and offers 1024-byte TPDUs.
    pub fn accept(stream: TcpStream, receive_timeout: Duration) -> Result<IsoConnection, Error> {
        stream.set_nodelay(true).map_err(Error::Io)?;
        stream
            .set_read_timeout(Some(receive_timeout))
            .map_err(Error::Io)?;
        stream
            .set_write_timeout(Some(receive_timeout))
            .map_err(Error::Io)?;
        let mut conn = IsoConnection {
            stream,
            buffer: Vec::new(),
            consumed: 0,
            receive_timeout,
            peer_reference: 0,
            tpdu_size: 1024,
        };
        let cr = conn.read_tpkt()?;
        let [_, COTP_CR, _, _, s1, s2, _, ..] = cr[..] else {
            return Err(Error::Connection(
                "expected a COTP connection request".into(),
            ));
        };
        conn.peer_reference = u16::from_be_bytes([s1, s2]);
        let [d1, d2] = conn.peer_reference.to_be_bytes();
        let cc = [9, COTP_CC, d1, d2, 0x00, 0x01, 0x00, 0xc0, 0x01, 0x0a];
        conn.write_all(&encode_tpkt(&cc)?)?;
        Ok(conn)
    }

    pub fn set_receive_timeout(&mut self, timeout: Duration) -> Result<(), Error> {
        self.stream
            .set_read_timeout(Some(timeout))
            .map_err(Error::Io)?;
        self.receive_timeout = timeout;
        Ok(())
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), Error> {
        self.stream.write_all(data).map_err(io_error)
    }

    /// Fill `buf` before `deadline`. The first read of a frame waits for the socket's own read
    /// timeout; every later one only for what is left, so that a peer that sends a frame byte by
    /// byte cannot hold the caller longer than the timeout.
    fn read_exact(
        &mut self,
        buf: &mut [u8],
        started: bool,
        deadline: Instant,
    ) -> Result<(), Error> {
        let mut filled = 0;
        while filled < buf.len() {
            let ready = &self.buffer[self.consumed..];
            if !ready.is_empty() {
                let n = ready.len().min(buf.len() - filled);
                buf[filled..filled + n].copy_from_slice(&ready[..n]);
                filled += n;
                self.consumed += n;
                continue;
            }
            if started || filled > 0 {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Error::Connection("timeout in the middle of a PDU".into()));
                }
                self.stream
                    .set_read_timeout(Some(left))
                    .map_err(Error::Io)?;
            }
            // take all that has arrived, so that a frame costs one system call and not two
            self.consumed = 0;
            self.buffer.resize(RECEIVE_BUFFER, 0);
            let received = self.stream.read(&mut self.buffer);
            self.buffer.truncate(*received.as_ref().unwrap_or(&0));
            match received {
                Ok(0) => return Err(Error::Connection("connection closed by peer".into())),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    let e = io_error(e);
                    if matches!(e, Error::Timeout) && (started || filled > 0) {
                        return Err(Error::Connection("timeout in the middle of a PDU".into()));
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Read one TPKT frame and return its payload (the COTP TPDU).
    pub fn read_tpkt(&mut self) -> Result<Vec<u8>, Error> {
        let wait = self.stream.read_timeout().map_err(Error::Io)?;
        let result = self.read_frame(false, Instant::now() + self.receive_timeout);
        // an error of the read says more than one of a socket it has broken
        let restored = self.stream.set_read_timeout(wait).map_err(Error::Io);
        result.and_then(|v| restored.map(|()| v))
    }

    /// Read one frame; `started`: it continues a PDU, so the wait for it ends at `deadline` as well.
    fn read_frame(&mut self, started: bool, deadline: Instant) -> Result<Vec<u8>, Error> {
        let mut header = [0u8; 4];
        self.read_exact(&mut header, started, deadline)?;
        if header[0] != 3 {
            return Err(Error::Connection(format!(
                "invalid TPKT version: {}",
                header[0]
            )));
        }
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        if length < 7 {
            return Err(Error::Connection("invalid TPKT length".into()));
        }
        let mut payload = vec![0u8; length - 4];
        self.read_exact(&mut payload, true, deadline)?;
        Ok(payload)
    }

    /// Send one S7 PDU in a COTP data TPDU.
    pub fn send(&mut self, pdu: &[u8]) -> Result<(), Error> {
        let frame = encode_tpkt(&encode_cotp_data(pdu))?;
        self.write_all(&frame)
    }

    /// Send S7 PDUs, each in a COTP data TPDU of its own, with one write.
    pub fn send_all(&mut self, pdus: &[Vec<u8>]) -> Result<(), Error> {
        let mut frames = Vec::with_capacity(pdus.iter().map(|p| p.len() + 7).sum());
        for pdu in pdus {
            frames.extend(encode_tpkt(&encode_cotp_data(pdu))?);
        }
        self.write_all(&frames)
    }

    /// Receive one S7 PDU, reassembling it when the peer split it over several COTP data TPDUs.
    /// The receive timeout bounds the whole PDU, however slowly it arrives.
    pub fn receive(&mut self) -> Result<Vec<u8>, Error> {
        let wait = self.stream.read_timeout().map_err(Error::Io)?;
        let result = self.read_pdu(Instant::now() + self.receive_timeout);
        // an error of the read says more than one of a socket it has broken
        let restored = self.stream.set_read_timeout(wait).map_err(Error::Io);
        result.and_then(|v| restored.map(|()| v))
    }

    fn read_pdu(&mut self, deadline: Instant) -> Result<Vec<u8>, Error> {
        let mut pdu = Vec::new();
        let mut started = false;
        loop {
            let tpdu = self.read_frame(started, deadline)?;
            pdu.extend_from_slice(decode_cotp_data(&tpdu)?);
            if pdu.len() > MAX_REASSEMBLED {
                return Err(Error::Connection(format!(
                    "a PDU of more than {MAX_REASSEMBLED} bytes"
                )));
            }
            // the EOT bit; decode_cotp_data has checked the length
            if tpdu[2] & 0x80 != 0 {
                return Ok(pdu);
            }
            started = true;
        }
    }

    /// Receive one S7 PDU, waiting at most `timeout`; `Ok(None)` when nothing arrived.
    pub fn receive_within(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        let previous = self.stream.read_timeout().map_err(Error::Io)?;
        self.stream
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))
            .map_err(Error::Io)?;
        let result = self.receive();
        self.stream.set_read_timeout(previous).map_err(Error::Io)?;
        match result {
            Ok(pdu) => Ok(Some(pdu)),
            Err(Error::Timeout) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Close the sending side, wait briefly for the peer to close, then drop the socket.
    /// RFC 1006 releases a connection by closing TCP; no disconnect request is sent.
    pub fn close(self) {
        let _ = self.stream.shutdown(Shutdown::Write);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut stream = self.stream;
        let mut buf = [0u8; 1024];
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            if stream
                .set_read_timeout(Some(left.max(Duration::from_millis(1))))
                .is_err()
            {
                break;
            }
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
}
