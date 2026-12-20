//! Unofficial Rust implementation of the classic Siemens S7 protocol.
#![forbid(unsafe_code)]

pub mod blocks;
pub mod client;
pub mod cursor;
pub mod datetime;
pub mod error;
pub mod hex;
pub mod routing;
pub mod s7;
pub mod szl;
pub mod transport;
pub mod userdata;

pub use blocks::BlockType;
pub use client::{Client, ConnectOptions, ReadItem, WriteItem};
pub use error::{DecodeError, EncodeError, Error};
pub use s7::Area;
