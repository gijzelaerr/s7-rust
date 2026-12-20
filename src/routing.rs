//! Routed connections: the 28-byte calling and called TSAPs of a COTP connection request that
//! name a PLC on another S7 subnet behind a gateway (libnodave's layout, as python-snap7 sends it).

/// The routing target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// First part of the S7 subnet ID.
    pub subnet_first: u16,
    /// Second part of the S7 subnet ID.
    pub subnet_second: u16,
    /// The target's address: one byte for MPI/PROFIBUS, four for IPv4 (1 to 16 bytes).
    pub address: Vec<u8>,
    /// The target's TSAP (connection type, rack/slot).
    pub tsap: u16,
}

impl Target {
    pub fn is_valid(&self) -> bool {
        (1..=16).contains(&self.address.len())
    }
}

pub const TSAP_LENGTH: usize = 28;

/// `01 00 00 02`, 22 zero bytes, then the local TSAP.
pub fn encode_calling_tsap(local_tsap: u16) -> Vec<u8> {
    let mut v = vec![1, 0, 0, 2];
    v.extend_from_slice(&[0; 22]);
    v.extend_from_slice(&local_tsap.to_be_bytes());
    v
}

/// `01 06 LEN 02`, the subnet ID, the zero-padded address and the target TSAP.
pub fn encode_called_tsap(target: &Target) -> Vec<u8> {
    let mut v = vec![1, 6, target.address.len() as u8, 2];
    v.extend_from_slice(&target.subnet_first.to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&target.subnet_second.to_be_bytes());
    v.extend_from_slice(&target.address);
    v.resize(v.len() + 16usize.saturating_sub(target.address.len()), 0);
    v.extend_from_slice(&target.tsap.to_be_bytes());
    v
}

/// Decode a routed called TSAP; `None` unless it is exactly the form [`encode_called_tsap`] writes.
pub fn decode_called_tsap(bytes: &[u8]) -> Option<Target> {
    if bytes.len() != 28
        || bytes[0] != 1
        || bytes[1] != 6
        || bytes[3] != 2
        || bytes[6] != 0
        || bytes[7] != 0
    {
        return None;
    }
    let n = bytes[2] as usize;
    let rest = &bytes[10..];
    if !(1..=16).contains(&n) || rest[n..16].iter().any(|&b| b != 0) {
        return None;
    }
    Some(Target {
        subnet_first: u16::from_be_bytes([bytes[4], bytes[5]]),
        subnet_second: u16::from_be_bytes([bytes[8], bytes[9]]),
        address: rest[..n].to_vec(),
        tsap: u16::from_be_bytes([rest[16], rest[17]]),
    })
}

/// A routed COTP connection request (CR TPDU).
pub fn encode_routed_connection_request(
    source_reference: u16,
    local_tsap: u16,
    target: &Target,
    tpdu_size_exponent: u8,
) -> Vec<u8> {
    let mut v = vec![69, 0xe0, 0, 0];
    v.extend_from_slice(&source_reference.to_be_bytes());
    v.push(0);
    v.extend_from_slice(&[0xc1, 28]);
    v.extend(encode_calling_tsap(local_tsap));
    v.extend_from_slice(&[0xc2, 28]);
    v.extend(encode_called_tsap(target));
    v.extend_from_slice(&[0xc0, 1, tpdu_size_exponent]);
    v
}
