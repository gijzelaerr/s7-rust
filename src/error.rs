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
