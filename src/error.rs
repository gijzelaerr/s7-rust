//! Error types shared by the codecs and the client.

use std::fmt;

/// Why a decoder refused its input. Offsets are byte positions in the decoded buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input ended at `offset`: `needed` bytes were wanted, `available` were left.
    UnexpectedEnd {
        offset: usize,
        needed: usize,
        available: usize,
    },
    /// A field has a value the decoder does not accept.
    InvalidField { offset: usize, message: String },
    /// A well-formed response in which the PLC refuses the request; see [`Error::Plc`].
    Plc { class: u8, code: u8 },
    /// A well-formed response in which the PLC refuses its only item; see [`Error::ItemFailure`].
    Item { code: u8 },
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

    /// The 16-bit error code of a USER_DATA response: the class, then the code.
    pub(crate) fn plc(error: u16) -> Self {
        let [class, code] = error.to_be_bytes();
        DecodeError::Plc { class, code }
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
            DecodeError::Plc { class, code } => write_plc_error(f, *class, *code),
            DecodeError::Item { code } => write_item_failure(f, 0, *code),
            DecodeError::TrailingBytes { offset, count } => {
                write!(f, "{count} trailing byte(s) at offset {offset}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why an encoder refused its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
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

fn write_plc_error(f: &mut fmt::Formatter<'_>, class: u8, code: u8) -> fmt::Result {
    write!(
        f,
        "the PLC refused the request: {} ({class:#04x}{code:02x})",
        error_class_text(class, code)
    )
}

fn write_item_failure(f: &mut fmt::Formatter<'_>, index: usize, code: u8) -> fmt::Result {
    write!(
        f,
        "item {index} failed: {} ({code:#04x})",
        return_code_text(code)
    )
}

/// Any failure of a client or server operation.
///
/// ```no_run
/// # let mut client = s7::Client::connect("192.168.0.10", 0, 1)?;
/// match client.db_read(1, 0, 4) {
///     Ok(data) => println!("{data:02x?}"),
///     Err(s7::Error::ItemFailure { code: 0x0a, .. }) => println!("there is no DB 1"),
///     Err(s7::Error::Plc { class, code }) => println!("refused: {class:#x} {code:#x}"),
///     Err(e) if e.is_connection_lost() => client.reconnect()?,
///     Err(e) => return Err(e),
/// }
/// # Ok::<(), s7::Error>(())
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A socket error.
    Io(std::io::Error),
    /// No reply within the receive timeout.
    Timeout,
    /// The connection failed, was closed or sent something that is not ISO on TCP.
    Connection(String),
    /// The PLC refused the whole request with this error class and code (0xd4 and 0x01 for
    /// error 0xD401); [`error_class_text`] has a text for the common ones.
    Plc { class: u8, code: u8 },
    /// The PLC refused an item of the request with this return code, 0x0a when the object does
    /// not exist; [`return_code_text`] has the texts. `index` is 0 for a request of one item.
    ItemFailure { index: usize, code: u8 },
    /// A reply that the codecs refuse.
    Decode(DecodeError),
    /// A request the codecs cannot encode.
    Encode(EncodeError),
    /// An argument the operation refuses before sending anything.
    InvalidArgument(String),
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
            Error::Plc { class, code } => write_plc_error(f, *class, *code),
            Error::ItemFailure { index, code } => write_item_failure(f, *index, *code),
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
        match e {
            DecodeError::Plc { class, code } => Error::Plc { class, code },
            DecodeError::Item { code } => Error::ItemFailure { index: 0, code },
            e => Error::Decode(e),
        }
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
