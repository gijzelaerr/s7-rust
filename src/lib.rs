//! Unofficial Rust implementation of the classic Siemens S7 protocol.
//!
//! [`Client`] talks to a PLC, [`logo::Logo`] to a LOGO!, [`ppi::PpiClient`] to an S7-200,
//! [`partner::Partner`] exchanges data with a peer, and [`server::Server`] emulates a PLC.
#![forbid(unsafe_code)]

mod asynchronous;
mod blocks;
mod client;
mod client_tags;
mod cursor;
pub mod datetime;
pub mod dbspec;
pub mod discovery;
mod error;
mod hex;
pub mod logo;
mod optimizer;
pub mod partner;
pub mod ppi;
mod routing;
mod s7;
pub mod server;
pub mod szl;
pub mod tags;
pub mod tagvalue;
mod transport;
pub mod typed;
mod userdata;

pub use asynchronous::{AsyncJob, Op};
pub use blocks::{BlockCounts, BlockInfo, BlockType, decode_pg_block_info};
pub use client::{Client, ConnectOptions, ReadItem, WriteItem, remote_tsap};
pub use error::{DecodeError, EncodeError, Error, error_class_text, return_code_text};
pub use routing::Target;
pub use s7::Area;
pub use tags::{Tag, parse_tag};
pub use tagvalue::Value;
pub use transport::Tsap;
pub use userdata::{CpuState, PlcDateTime, Szl};

/// The codecs, for this package's own tools and tests. Not part of the public API: anything here
/// may change or go in any release.
#[doc(hidden)]
pub mod internal {
    pub mod blocks {
        pub use crate::blocks::*;
    }
    pub mod hex {
        pub use crate::hex::*;
    }
    pub mod model {
        pub use crate::server::model::*;
    }
    pub mod optimizer {
        pub use crate::optimizer::*;
    }
    pub mod pdu {
        pub use crate::s7::*;
    }
    pub mod routing {
        pub use crate::routing::*;
    }
    pub mod session {
        pub use crate::server::session::*;
    }
    pub mod transport {
        pub use crate::transport::*;
    }
    pub mod userdata {
        pub use crate::userdata::*;
    }
}
