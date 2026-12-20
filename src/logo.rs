//! LOGO! 0BA7/0BA8 variable memory (VM) as python-snap7's `snap7.logo` reads and writes it, a
//! port of s7-lean's `Logo`. The VM is DB 1; addresses are `V10.3` (a bit), `V10` (a byte),
//! `VW20` (a signed word) and `VD30` (a signed double word).

use std::fmt;

use crate::client::{Client, ConnectOptions};
use crate::error::Error;
use crate::s7::Area;
use crate::transport::Tsap;

/// The width of a VM access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmKind {
    Bit,
    Byte,
    Word,
    DWord,
}

/// A parsed VM address: the kind and the start, `8 * byte + bit` for a bit (what
/// python-snap7's `parse_address` returns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmAddress {
    pub kind: VmKind,
    pub start: u32,
}

/// Why a VM address was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmError(pub &'static str);

impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for VmError {}

fn number(s: &str) -> Result<u32, VmError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VmError("invalid number"));
    }
    let significant = s.trim_start_matches('0');
    if significant.len() > 9 {
        return Err(VmError("address out of range"));
    }
    Ok(significant.parse().unwrap_or(0))
}

fn bit_address(s: &str) -> Result<u32, VmError> {
    let (byte, bit) = s.split_once('.').ok_or(VmError("not a bit address"))?;
    if byte.chars().count() > 4 {
        return Err(VmError("a bit address has at most four byte digits"));
    }
    let n = number(byte)?;
    let b = match bit.as_bytes() {
        [c @ b'0'..=b'7'] => u32::from(c - b'0'),
        _ => return Err(VmError("invalid bit")),
    };
    Ok(8 * n + b)
}

fn plain(s: &str) -> Result<VmAddress, VmError> {
    Ok(if s.contains('.') {
        VmAddress {
            kind: VmKind::Bit,
            start: bit_address(s)?,
        }
    } else {
        VmAddress {
            kind: VmKind::Byte,
            start: number(s)?,
        }
    })
}

impl VmAddress {
    /// python-snap7's `parse_address`.
    pub fn parse(address: &str) -> Result<VmAddress, VmError> {
        let body = address
            .strip_prefix('V')
            .ok_or(VmError("Unknown address format"))?;
        if let Some(rest) = body.strip_prefix('W') {
            Ok(VmAddress {
                kind: VmKind::Word,
                start: number(rest)?,
            })
        } else if let Some(rest) = body.strip_prefix('D') {
            Ok(VmAddress {
                kind: VmKind::DWord,
                start: number(rest)?,
            })
        } else {
            plain(body)
        }
    }

    /// The DB 1 range a read or write accesses: the byte offset and the size. A bit is read
    /// and written back as its whole byte.
    pub fn access(&self) -> (u32, usize) {
        match self.kind {
            VmKind::Bit => (self.start / 8, 1),
            VmKind::Byte => (self.start, 1),
            VmKind::Word => (self.start, 2),
            VmKind::DWord => (self.start, 4),
        }
    }

    /// `Logo.read()` on the bytes of [`VmAddress::access`]: the bit, the unsigned byte, or
    /// the signed big-endian word or double word.
    pub fn decode(&self, data: &[u8]) -> Option<i64> {
        match (self.kind, data) {
            (VmKind::Bit, [b]) => Some(i64::from(b >> (self.start % 8) & 1)),
            (VmKind::Byte, [b]) => Some(i64::from(*b)),
            (VmKind::Word, [a, b]) => Some(i64::from(i16::from_be_bytes([*a, *b]))),
            (VmKind::DWord, [a, b, c, d]) => Some(i64::from(i32::from_be_bytes([*a, *b, *c, *d]))),
            _ => None,
        }
    }

    /// `Logo.write()`'s bytes for `value`. `current` is the byte a bit write reads first
    /// (the other kinds ignore it); `None` when `value` is out of the kind's range.
    pub fn encode(&self, value: i64, current: u8) -> Option<Vec<u8>> {
        match self.kind {
            VmKind::Bit => {
                let mask = 1u8 << (self.start % 8);
                Some(vec![if value > 0 {
                    current | mask
                } else {
                    current & !mask
                }])
            }
            VmKind::Byte => u8::try_from(value).ok().map(|v| vec![v]),
            VmKind::Word => i16::try_from(value).ok().map(|v| v.to_be_bytes().to_vec()),
            VmKind::DWord => i32::try_from(value).ok().map(|v| v.to_be_bytes().to_vec()),
        }
    }
}

impl fmt::Display for VmAddress {
    /// The address's text, without leading zeros.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            VmKind::Bit => write!(f, "V{}.{}", self.start / 8, self.start % 8),
            VmKind::Byte => write!(f, "V{}", self.start),
            VmKind::Word => write!(f, "VW{}", self.start),
            VmKind::DWord => write!(f, "VD{}", self.start),
        }
    }
}

/// A LOGO! connection: a [`Client`] connected with the LOGO!'s TSAPs.
pub struct Logo {
    client: Client,
}

impl Logo {
    /// Connect with the client TSAP (`0x1000` for 10.00) and the LOGO! server TSAP (`0x2000`
    /// for 20.00), as configured in LOGO!Soft Comfort.
    pub fn connect(
        host: &str,
        local_tsap: u16,
        logo_tsap: u16,
        options: ConnectOptions,
    ) -> Result<Logo, Error> {
        Ok(Logo {
            client: Client::connect_tsap(host, local_tsap, Tsap::Word(logo_tsap), options)?,
        })
    }

    /// The underlying client.
    pub fn client(&mut self) -> &mut Client {
        &mut self.client
    }

    fn address(vm_address: &str) -> Result<VmAddress, Error> {
        VmAddress::parse(vm_address)
            .map_err(|e| Error::InvalidArgument(format!("{vm_address}: {e}")))
    }

    /// `Logo.read()`: the value at a VM address.
    pub fn read(&mut self, vm_address: &str) -> Result<i64, Error> {
        let a = Self::address(vm_address)?;
        let (offset, size) = a.access();
        let data = self
            .client
            .read_area(Area::DataBlocks, 1, offset as usize, size)?;
        a.decode(&data)
            .ok_or_else(|| Error::Decode(crate::DecodeError::field(0, "short VM read")))
    }

    /// `Logo.write()`: write a value; a bit write reads its byte first and keeps the other
    /// bits.
    pub fn write(&mut self, vm_address: &str, value: i64) -> Result<(), Error> {
        let a = Self::address(vm_address)?;
        let (offset, _) = a.access();
        let current = if a.kind == VmKind::Bit {
            self.client
                .read_area(Area::DataBlocks, 1, offset as usize, 1)?
                .first()
                .copied()
                .unwrap_or(0)
        } else {
            0
        };
        let data = a.encode(value, current).ok_or_else(|| {
            Error::InvalidArgument(format!("{vm_address}: value {value} out of range"))
        })?;
        self.client
            .write_area(Area::DataBlocks, 1, offset as usize, &data)
    }

    /// Close the connection.
    pub fn disconnect(&mut self) {
        self.client.disconnect();
    }
}
