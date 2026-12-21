//! Unofficial Rust implementation of the classic Siemens S7 protocol.
#![forbid(unsafe_code)]

pub mod asynchronous;
pub mod blocks;
pub mod client;
mod client_tags;
pub mod cursor;
pub mod datetime;
pub mod dbspec;
pub mod discovery;
pub mod error;
pub mod hex;
pub mod logo;
pub mod optimizer;
pub mod partner;
pub mod ppi;
pub mod routing;
pub mod s7;
pub mod server;
pub mod szl;
pub mod tags;
pub mod tagvalue;
pub mod transport;
pub mod typed;
pub mod userdata;

pub use asynchronous::{AsyncJob, Op};
pub use blocks::BlockType;
pub use client::{Client, ConnectOptions, ReadItem, WriteItem};
pub use error::{DecodeError, EncodeError, Error};
pub use s7::Area;
pub use tags::{Tag, parse_tag};
pub use tagvalue::Value;
