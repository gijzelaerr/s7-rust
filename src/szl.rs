//! SZL records as python-snap7's `snap7.szl` typed getters read them, and the diagnostic buffer.
//!
//! These getters are lenient on purpose (python-snap7's readings): they take the bytes
//! `read_szl` returns, header included, and leave a field at its default when the bytes run out.
//! The strict parsers the client's own operations use are in [`crate::userdata`].

use crate::error::DecodeError;
use crate::userdata::Szl;

fn slice(d: &[u8], a: usize, b: usize) -> &[u8] {
    let start = a.min(d.len());
    let end = start + b.saturating_sub(a).min(d.len() - start);
    &d[start..end]
}

fn rstrip<'a>(strip: &[u8], d: &'a [u8]) -> &'a [u8] {
    let end = d
        .iter()
        .rposition(|b| !strip.contains(b))
        .map_or(0, |i| i + 1);
    &d[..end]
}

fn visible(d: &[u8]) -> &[u8] {
    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
    &d[..end]
}

fn get(d: &[u8], o: usize) -> u8 {
    d.get(o).copied().unwrap_or(0)
}

fn u16_at(d: &[u8], o: usize) -> u32 {
    u32::from(get(d, o)) * 256 + u32::from(get(d, o + 1))
}

fn u32_at(d: &[u8], o: usize) -> u32 {
    u16_at(d, o) * 65536 + u16_at(d, o + 2)
}

fn text_field(d: &[u8], a: usize, b: usize) -> Vec<u8> {
    if b <= d.len() {
        visible(rstrip(&[0], slice(d, a, b))).to_vec()
    } else {
        Vec::new()
    }
}

/// SZL 0x001C as `get_cpu_info` reads it (raw bytes of each text field).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CpuInfo {
    pub module_type_name: Vec<u8>,
    pub serial_number: Vec<u8>,
    pub as_name: Vec<u8>,
    pub copyright: Vec<u8>,
    pub module_name: Vec<u8>,
}

pub fn cpu_info(d: &[u8]) -> CpuInfo {
    CpuInfo {
        as_name: text_field(d, 6, 30),
        module_name: text_field(d, 40, 64),
        copyright: text_field(d, 108, 134),
        serial_number: text_field(d, 142, 166),
        module_type_name: text_field(d, 176, 208),
    }
}

/// The CPU status `get_cpu_state` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuStatus {
    Run,
    Stop,
    Unknown,
}

/// SZL 0x0424: `None` (python-snap7 raises) for fewer than 8 bytes.
pub fn cpu_state(d: &[u8]) -> Option<CpuStatus> {
    if d.len() < 8 {
        return None;
    }
    let mode = d[7];
    Some(if mode == 0 {
        CpuStatus::Unknown
    } else if mode % 16 == 8 {
        CpuStatus::Run
    } else {
        CpuStatus::Stop
    })
}

/// SZL 0x0131 as `get_cp_info` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpInfo {
    pub max_pdu_length: u32,
    pub max_connections: u32,
    pub max_mpi_rate: u32,
    pub max_bus_rate: u32,
}

pub fn cp_info(d: &[u8]) -> CpInfo {
    let n = d.len();
    CpInfo {
        max_pdu_length: if n >= 8 { u16_at(d, 6) } else { 0 },
        max_connections: if n >= 10 { u16_at(d, 8) } else { 0 },
        max_mpi_rate: if n >= 14 { u32_at(d, 10) } else { 0 },
        max_bus_rate: if n >= 18 { u32_at(d, 14) } else { 0 },
    }
}

/// SZL 0x0232 as `get_protection` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Protection {
    pub sch_schal: u32,
    pub sch_par: u32,
    pub sch_rel: u32,
    pub bart_sch: u32,
    pub anl_sch: u32,
}

pub fn protection(d: &[u8]) -> Protection {
    let n = d.len();
    Protection {
        sch_schal: if n >= 8 { u16_at(d, 6) } else { 0 },
        sch_par: if n >= 10 { u16_at(d, 8) } else { 0 },
        sch_rel: if n >= 12 { u16_at(d, 10) } else { 0 },
        bart_sch: if n >= 14 { u16_at(d, 12) } else { 0 },
        anl_sch: if n >= 16 { u16_at(d, 14) } else { 0 },
    }
}

/// SZL 0x0011 as `get_order_code` reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OrderCode {
    pub code: Vec<u8>,
    pub v1: u8,
    pub v2: u8,
    pub v3: u8,
}

fn flat(d: &[u8]) -> OrderCode {
    let p = &d[4.min(d.len())..];
    let Some(m) = p.windows(4).position(|w| w == b"6ES7") else {
        return OrderCode::default();
    };
    let code = if m + 20 <= p.len() {
        rstrip(&[0, 0x20], slice(p, m, m + 20)).to_vec()
    } else {
        Vec::new()
    };
    if m + 24 <= p.len() {
        OrderCode {
            code,
            v1: get(p, m + 21),
            v2: get(p, m + 22),
            v3: get(p, m + 23),
        }
    } else {
        OrderCode {
            code,
            ..OrderCode::default()
        }
    }
}

fn order_code_raw(d: &[u8]) -> OrderCode {
    if d.len() < 4 {
        return OrderCode::default();
    }
    let len = u16_at(d, 0) as usize;
    let ndr = u16_at(d, 2) as usize;
    if len < 22 || ndr < 1 || 4 + len * ndr > d.len() {
        return OrderCode::default();
    }
    let mut oc = OrderCode::default();
    let (mut has7, mut found) = (false, false);
    for i in 0..ndr {
        let r = slice(d, 4 + i * len, 4 + i * len + len);
        let id = u16_at(r, 0);
        let version = |r: &[u8], o: usize| (get(r, o), get(r, o + 1), get(r, o + 2));
        if id == 1 && len >= 22 {
            found = true;
            oc.code = rstrip(&[0, 0x20], slice(r, 2, 22)).to_vec();
            if len >= 26 && !has7 && (get(r, 23) != 0 || get(r, 24) != 0) {
                (oc.v1, oc.v2, oc.v3) = version(r, 23);
            }
        } else if id == 2 && len >= 26 && oc.v1 == 0 && !has7 {
            (oc.v1, oc.v2, oc.v3) = version(r, 23);
            found = true;
        } else if id == 7 && len >= 28 {
            (oc.v1, oc.v2, oc.v3) = version(r, len - 3);
            found = true;
            has7 = true;
        } else if id == 0x81 {
            found = true;
        }
    }
    if found { oc } else { flat(d) }
}

pub fn order_code(d: &[u8]) -> OrderCode {
    let mut o = order_code_raw(d);
    o.code = visible(&o.code).to_vec();
    o
}

/// One diagnostic buffer record (SZL 0x00A0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticEntry {
    pub event_id: u16,
    /// The five words of event information.
    pub info: [u8; 10],
    /// The DATE_AND_TIME time stamp as sent.
    pub timestamp: [u8; 8],
}

/// The 20-byte records of an SZL xyA0 reply.
pub fn parse_diagnostic_buffer(szl: &Szl) -> Result<Vec<DiagnosticEntry>, DecodeError> {
    let expected = szl.record_length as usize * szl.record_count as usize;
    if szl.data.len() != expected {
        return Err(DecodeError::field(
            0,
            format!(
                "SZL records require {expected} data bytes, got {}",
                szl.data.len()
            ),
        ));
    }
    if szl.id % 256 != 0xa0 {
        return Err(DecodeError::field(
            0,
            format!("expected an SZL xyA0 diagnostic buffer, got {}", szl.id),
        ));
    }
    if szl.record_length != 20 {
        return Err(DecodeError::field(
            0,
            format!(
                "diagnostic buffer records are 20 bytes, got {}",
                szl.record_length
            ),
        ));
    }
    Ok(szl
        .data
        .as_chunks::<20>()
        .0
        .iter()
        .map(|r| DiagnosticEntry {
            event_id: u16::from_be_bytes([r[0], r[1]]),
            info: r[2..12].try_into().unwrap_or_default(),
            timestamp: r[12..20].try_into().unwrap_or_default(),
        })
        .collect())
}

/// One record of SZL 0x0025, "assignment of process image partitions to OBs" (Siemens, S7-300/S7-400
/// system status list). SZL 0x0025 is not a force table: no S7 CPU reports forced bits through an SZL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessImagePartition {
    /// Process image partition number (0 is OB 1's).
    pub partition: u8,
    /// `PPI_use`: bit 0 inputs and bit 1 outputs are updated by the system for the OB, bit 2 inputs and bit 3
    /// outputs by SYNC_PI/SYNC_PO in a clock-synchronous interrupt OB.
    pub usage: u8,
    /// The OB the partition is assigned to.
    pub ob: u8,
}

/// The four-byte records of an SZL 0x0025, 0x0125 or 0x0225 reply (partition, usage, OB, reserved), as
/// python-snap7's `parse_process_image_partitions_szl` reads them. The reserved byte is not read.
pub fn parse_process_image_partitions(
    szl: &Szl,
) -> Result<Vec<ProcessImagePartition>, DecodeError> {
    let expected = szl.record_length as usize * szl.record_count as usize;
    if szl.data.len() != expected {
        return Err(DecodeError::field(
            0,
            format!(
                "SZL records require {expected} data bytes, got {}",
                szl.data.len()
            ),
        ));
    }
    if !matches!(szl.id, 0x0025 | 0x0125 | 0x0225) {
        return Err(DecodeError::field(
            0,
            format!(
                "expected process image partitions (SZL 0x0025, 0x0125 or 0x0225), got {:#06x}",
                szl.id
            ),
        ));
    }
    if szl.record_length != 4 {
        return Err(DecodeError::field(
            0,
            format!(
                "process image partition records are 4 bytes, got {}",
                szl.record_length
            ),
        ));
    }
    Ok(szl
        .data
        .as_chunks::<4>()
        .0
        .iter()
        .map(|r| ProcessImagePartition {
            partition: r[0],
            usage: r[1],
            ob: r[2],
        })
        .collect())
}
