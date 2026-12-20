//! Unofficial Rust implementation of the classic Siemens S7 protocol.
#![forbid(unsafe_code)]

pub mod blocks;
pub mod cursor;
pub mod datetime;
pub mod error;
pub mod hex;
pub mod routing;
pub mod s7;
pub mod szl;
pub mod userdata;

pub use error::{DecodeError, EncodeError};
