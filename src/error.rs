//! Error types shared by the codecs and the client.

use std::fmt;

/// Why a decoder refused its input. Offsets are byte positions in the decoded buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ended at `offset`: `needed` bytes were wanted, `available` were left.
    UnexpectedEnd {
        offset: usize,
        needed: usize,
        available: usize,
    },
    /// A field has a value the decoder does not accept.
    InvalidField { offset: usize, message: String },
    /// A well-formed response in which the PLC reports failure.
    RemoteFailure { offset: usize, message: String },
    /// Bytes are left over after a complete value.
    TrailingBytes { offset: usize, count: usize },
}

impl DecodeError {
    pub(crate) fn field(offset: usize, message: impl Into<String>) -> Self {
        DecodeError::InvalidField {
            offset,
            message: message.into(),
        }
    }

    pub(crate) fn remote(offset: usize, message: impl Into<String>) -> Self {
        DecodeError::RemoteFailure {
            offset,
            message: message.into(),
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::UnexpectedEnd {
                offset,
                needed,
                available,
            } => {
                write!(
                    f,
                    "input ends at offset {offset}: {needed} byte(s) needed, {available} available"
                )
            }
            DecodeError::InvalidField { offset, message } => {
                write!(f, "invalid field at offset {offset}: {message}")
            }
            DecodeError::RemoteFailure { offset, message } => {
                write!(f, "PLC reported failure (offset {offset}): {message}")
            }
            DecodeError::TrailingBytes { offset, count } => {
                write!(f, "{count} trailing byte(s) at offset {offset}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why an encoder refused its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    ParametersTooLarge {
        size: usize,
        maximum: usize,
    },
    DataTooLarge {
        size: usize,
        maximum: usize,
    },
    InvalidSize(usize),
    InvalidPayloadSize {
        actual: usize,
        expected: usize,
    },
    InvalidDbNumber(u16),
    AddressTooLarge(usize),
    CounterTimerSpansRequests {
        count: usize,
        maximum: usize,
    },
    /// Any other argument the encoder refuses.
    Invalid(String),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::ParametersTooLarge { size, maximum } => {
                write!(f, "parameters too large: {size} > {maximum}")
            }
            EncodeError::DataTooLarge { size, maximum } => {
                write!(f, "data too large: {size} > {maximum}")
            }
            EncodeError::InvalidSize(size) => write!(f, "invalid size {size}"),
            EncodeError::InvalidPayloadSize { actual, expected } => {
                write!(f, "payload has {actual} byte(s), expected {expected}")
            }
            EncodeError::InvalidDbNumber(db) => {
                write!(f, "DB number {db} is only valid for the DB area")
            }
            EncodeError::AddressTooLarge(start) => {
                write!(f, "address {start} does not fit in 24 bits")
            }
            EncodeError::CounterTimerSpansRequests { count, maximum } => {
                write!(
                    f,
                    "{count} counters/timers need more than one request (at most {maximum})"
                )
            }
            EncodeError::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for EncodeError {}

/// Any failure of a client or server operation.
#[derive(Debug)]
pub enum Error {
    /// A socket error.
    Io(std::io::Error),
    /// No reply within the receive timeout.
    Timeout,
    /// The connection failed, was closed or sent something that is not ISO on TCP.
    Connection(String),
    /// A reply that the codecs refuse, or one in which the PLC reports failure.
    Decode(DecodeError),
    /// A request the codecs cannot encode.
    Encode(EncodeError),
    /// An argument the operation refuses before sending anything.
    InvalidArgument(String),
    /// The PLC answered one item of a multi-item request with this return code.
    ItemFailure { index: usize, code: u8 },
    /// The operation is not connected.
    NotConnected,
}

impl Error {
    /// Whether the connection is unusable after this error.
    pub fn is_connection_lost(&self) -> bool {
        matches!(
            self,
            Error::Io(_) | Error::Timeout | Error::Connection(_) | Error::NotConnected
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Timeout => f.write_str("receive timeout"),
            Error::Connection(m) => write!(f, "connection error: {m}"),
            Error::Decode(e) => write!(f, "{e}"),
            Error::Encode(e) => write!(f, "cannot encode the request: {e}"),
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::ItemFailure { index, code } => {
                write!(
                    f,
                    "item {index} failed: {} ({code:#04x})",
                    return_code_text(*code)
                )
            }
            Error::NotConnected => f.write_str("not connected"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Decode(e) => Some(e),
            Error::Encode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Error::Decode(e)
    }
}

impl From<EncodeError> for Error {
    fn from(e: EncodeError) -> Self {
        Error::Encode(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// The text of an S7 data-item return code.
pub fn return_code_text(code: u8) -> &'static str {
    match code {
        0x00 => "reserved",
        0x01 => "hardware error",
        0x03 => "accessing the object not allowed",
        0x05 => "invalid address",
        0x06 => "data type not supported",
        0x07 => "data type inconsistent",
        0x0a => "object does not exist",
        0xff => "success",
        _ => "unknown return code",
    }
}

/// The text of an S7 header error class and code (python-snap7's table of the common ones).
pub fn error_class_text(class: u8, code: u8) -> &'static str {
    match (class, code) {
        (0x81, 0x04) => "context is not supported (function not available)",
        (0x81, _) => "application relationship error",
        (0x82, _) => "object definition error",
        (0x83, _) => "no resources available",
        (0x84, _) => "error on service processing",
        (0x85, 0x00) => "PDU size error",
        (0x85, _) => "error on supplies",
        (0x87, _) => "access error",
        (0xd2, _) => "PLC is not in the right state or the operation is not permitted",
        _ => "PLC error",
    }
}
