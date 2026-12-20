//! S7 PDU headers, the setup-communication job and memory-area reads and writes.
//!
//! Every decoder here is total: it checks lengths, discriminators and the PDU reference
//! before it hands out any payload, and rejects trailing bytes.

use crate::cursor::Cursor;
use crate::error::{DecodeError, EncodeError};

pub const PROTOCOL_ID: u8 = 0x32;
pub const JOB_TYPE: u8 = 0x01;
pub const ACK_TYPE: u8 = 0x02;
pub const ACK_DATA_TYPE: u8 = 0x03;
pub const USER_DATA_TYPE: u8 = 0x07;
pub const READ_FUNCTION: u8 = 0x04;
pub const WRITE_FUNCTION: u8 = 0x05;
pub const SETUP_COMMUNICATION_FUNCTION: u8 = 0xf0;
pub const BYTE_TRANSPORT_SIZE: u8 = 0x04;
pub const OCTET_TRANSPORT_SIZE: u8 = 0x09;
pub const JOB_HEADER_SIZE: usize = 10;
pub const RESPONSE_HEADER_SIZE: usize = 12;
pub const MAX_SECTION_SIZE: usize = 65535;
/// Most items one read or write job may carry.
pub const MAX_ITEM_COUNT: usize = 20;

/// An S7 job PDU (type 1): the header's reference and the two sections.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Job {
    pub reference: u16,
    pub parameters: Vec<u8>,
    pub data: Vec<u8>,
}

fn check_sections(parameters: &[u8], data: &[u8]) -> Result<(), EncodeError> {
    if parameters.len() > MAX_SECTION_SIZE {
        return Err(EncodeError::ParametersTooLarge {
            size: parameters.len(),
            maximum: MAX_SECTION_SIZE,
        });
    }
    if data.len() > MAX_SECTION_SIZE {
        return Err(EncodeError::DataTooLarge {
            size: data.len(),
            maximum: MAX_SECTION_SIZE,
        });
    }
    Ok(())
}

fn header(pdu_type: u8, reference: u16, parameters: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + parameters.len() + data.len());
    out.extend_from_slice(&[PROTOCOL_ID, pdu_type, 0, 0]);
    out.extend_from_slice(&reference.to_be_bytes());
    out.extend_from_slice(&(parameters.len() as u16).to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out
}

/// Encode an S7 job PDU.
pub fn encode_job(job: &Job) -> Result<Vec<u8>, EncodeError> {
    check_sections(&job.parameters, &job.data)?;
    let mut out = header(JOB_TYPE, job.reference, &job.parameters, &job.data);
    out.extend_from_slice(&job.parameters);
    out.extend_from_slice(&job.data);
    Ok(out)
}

pub(crate) fn job(reference: u16, parameters: Vec<u8>) -> Result<Vec<u8>, EncodeError> {
    encode_job(&Job {
        reference,
        parameters,
        data: Vec::new(),
    })
}

/// Decode exactly one S7 job PDU.
pub fn decode_job(pdu: &[u8]) -> Result<Job, DecodeError> {
    let mut c = Cursor::new(pdu);
    let protocol = c.u8()?;
    if protocol != PROTOCOL_ID {
        return Err(DecodeError::field(
            0,
            format!("expected S7 protocol ID 0x32, got {protocol}"),
        ));
    }
    let pdu_type = c.u8()?;
    if pdu_type != JOB_TYPE {
        return Err(DecodeError::field(
            1,
            format!("expected S7 job, got {pdu_type}"),
        ));
    }
    c.u16()?;
    let reference = c.u16()?;
    let parameter_length = c.u16()? as usize;
    let data_length = c.u16()? as usize;
    let expected = JOB_HEADER_SIZE + parameter_length + data_length;
    if expected != pdu.len() {
        return Err(DecodeError::field(
            6,
            format!(
                "S7 section lengths require {expected} bytes, got {}",
                pdu.len()
            ),
        ));
    }
    let parameters = c.bytes(parameter_length)?.to_vec();
    let data = c.bytes(data_length)?.to_vec();
    c.finish()?;
    Ok(Job {
        reference,
        parameters,
        data,
    })
}

/// Setup-communication parameters (function 0xF0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupCommunication {
    pub max_amq_caller: u16,
    pub max_amq_callee: u16,
    pub pdu_length: u16,
}

impl Default for SetupCommunication {
    fn default() -> Self {
        SetupCommunication {
            max_amq_caller: 1,
            max_amq_callee: 1,
            pdu_length: 480,
        }
    }
}

impl SetupCommunication {
    pub fn parameters(&self) -> Vec<u8> {
        let mut p = vec![SETUP_COMMUNICATION_FUNCTION, 0];
        p.extend_from_slice(&self.max_amq_caller.to_be_bytes());
        p.extend_from_slice(&self.max_amq_callee.to_be_bytes());
        p.extend_from_slice(&self.pdu_length.to_be_bytes());
        p
    }
}

pub fn encode_setup_communication(
    reference: u16,
    setup: &SetupCommunication,
) -> Result<Vec<u8>, EncodeError> {
    job(reference, setup.parameters())
}

/// An S7 ACK (type 2) or ACK_DATA (type 3) PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub pdu_type: u8,
    pub reference: u16,
    pub parameters: Vec<u8>,
    pub data: Vec<u8>,
    pub error_class: u8,
    pub error_code: u8,
}

/// Encode any ACK or ACK_DATA response, the canonical form of what [`decode_response`] accepts.
pub fn encode_response(response: &Response) -> Result<Vec<u8>, EncodeError> {
    check_sections(&response.parameters, &response.data)?;
    let mut out = header(
        response.pdu_type,
        response.reference,
        &response.parameters,
        &response.data,
    );
    out.push(response.error_class);
    out.push(response.error_code);
    out.extend_from_slice(&response.parameters);
    out.extend_from_slice(&response.data);
    Ok(out)
}

/// Encode a successful ACK_DATA response (for PLC-initiated jobs such as a download).
pub fn encode_ack_data(
    reference: u16,
    parameters: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    encode_response(&Response {
        pdu_type: ACK_DATA_TYPE,
        reference,
        parameters: parameters.to_vec(),
        data: data.to_vec(),
        error_class: 0,
        error_code: 0,
    })
}

/// Decode exactly one ACK or ACK_DATA PDU.
pub fn decode_response(pdu: &[u8]) -> Result<Response, DecodeError> {
    let mut c = Cursor::new(pdu);
    let protocol = c.u8()?;
    if protocol != PROTOCOL_ID {
        return Err(DecodeError::field(
            0,
            format!("expected S7 protocol ID 0x32, got {protocol}"),
        ));
    }
    let pdu_type = c.u8()?;
    if pdu_type != ACK_TYPE && pdu_type != ACK_DATA_TYPE {
        return Err(DecodeError::field(
            1,
            format!("expected S7 ACK or ACK_DATA, got {pdu_type}"),
        ));
    }
    c.u16()?;
    let reference = c.u16()?;
    let parameter_length = c.u16()? as usize;
    let data_length = c.u16()? as usize;
    let error_class = c.u8()?;
    let error_code = c.u8()?;
    let expected = RESPONSE_HEADER_SIZE + parameter_length + data_length;
    if expected != pdu.len() {
        return Err(DecodeError::field(
            6,
            format!(
                "S7 section lengths require {expected} bytes, got {}",
                pdu.len()
            ),
        ));
    }
    let parameters = c.bytes(parameter_length)?.to_vec();
    let data = c.bytes(data_length)?.to_vec();
    c.finish()?;
    Ok(Response {
        pdu_type,
        reference,
        parameters,
        data,
        error_class,
        error_code,
    })
}

/// Check the reference, the PLC status, the PDU type and the function code of a job response.
pub fn validate_response(
    response: &Response,
    reference: u16,
    function: u8,
) -> Result<(), DecodeError> {
    if response.reference != reference {
        return Err(DecodeError::field(
            4,
            format!(
                "expected PDU reference {reference}, got {}",
                response.reference
            ),
        ));
    }
    if response.error_class != 0 || response.error_code != 0 {
        return Err(DecodeError::remote(
            10,
            format!("PLC error {}:{}", response.error_class, response.error_code),
        ));
    }
    if response.pdu_type != ACK_DATA_TYPE {
        return Err(DecodeError::field(
            1,
            format!(
                "expected S7 ACK_DATA for an error-free job response, got PDU type {}",
                response.pdu_type
            ),
        ));
    }
    let actual = Cursor::new(&response.parameters).u8()?;
    if actual != function {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "unexpected S7 response function",
        ));
    }
    Ok(())
}

/// [`validate_response`] that also accepts a plain ACK (type 2).
pub fn validate_acknowledgement(
    response: &Response,
    reference: u16,
    function: u8,
) -> Result<(), DecodeError> {
    let mut r = response.clone();
    r.pdu_type = ACK_DATA_TYPE;
    validate_response(&r, reference, function)
}

/// Decode a setup-communication reply; the negotiated PDU length must be at least 240.
pub fn decode_setup_communication(
    reference: u16,
    response: &Response,
) -> Result<SetupCommunication, DecodeError> {
    validate_response(response, reference, SETUP_COMMUNICATION_FUNCTION)?;
    if response.parameters.len() != 8 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "setup-communication parameters must be eight bytes",
        ));
    }
    let mut c = Cursor::at(&response.parameters, 2);
    let max_amq_caller = c.u16()?;
    let max_amq_callee = c.u16()?;
    let pdu_length = c.u16()?;
    c.finish()?;
    if pdu_length < 240 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 6,
            format!("negotiated PDU length is too small: {pdu_length}"),
        ));
    }
    Ok(SetupCommunication {
        max_amq_caller,
        max_amq_callee,
        pdu_length,
    })
}

/// A memory area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Area {
    /// Process inputs (I/E/PE), 0x81.
    Inputs,
    /// Process outputs (Q/A/PA), 0x82.
    Outputs,
    /// Markers / flags (M), 0x83.
    Markers,
    /// Data blocks (DB), 0x84.
    DataBlocks,
    /// Counters (C/Z), 0x1C; addressed by counter number.
    Counters,
    /// Timers (T), 0x1D; addressed by timer number.
    Timers,
}

impl Area {
    pub fn code(self) -> u8 {
        match self {
            Area::Inputs => 0x81,
            Area::Outputs => 0x82,
            Area::Markers => 0x83,
            Area::DataBlocks => 0x84,
            Area::Counters => 0x1c,
            Area::Timers => 0x1d,
        }
    }

    pub fn from_code(code: u8) -> Option<Area> {
        Some(match code {
            0x81 => Area::Inputs,
            0x82 => Area::Outputs,
            0x83 => Area::Markers,
            0x84 => Area::DataBlocks,
            0x1c => Area::Counters,
            0x1d => Area::Timers,
            _ => return None,
        })
    }

    pub fn word_length(self) -> u8 {
        match self {
            Area::Counters => 0x1c,
            Area::Timers => 0x1d,
            _ => 0x02,
        }
    }

    /// Bytes per element: 2 for counters and timers, otherwise 1.
    pub fn element_size(self) -> usize {
        if self.uses_element_address() { 2 } else { 1 }
    }

    pub fn uses_element_address(self) -> bool {
        matches!(self, Area::Counters | Area::Timers)
    }

    pub fn data_transport_size(self) -> u8 {
        if self.uses_element_address() {
            OCTET_TRANSPORT_SIZE
        } else {
            BYTE_TRANSPORT_SIZE
        }
    }
}

/// `count` elements of an area starting at element `start` (a byte offset, or a counter/timer number).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRange {
    pub area: Area,
    pub db_number: u16,
    pub start: usize,
    pub count: usize,
}

impl MemoryRange {
    pub fn wire_address(&self) -> usize {
        if self.area.uses_element_address() {
            self.start
        } else {
            self.start * 8
        }
    }

    pub fn last_wire_address(&self) -> usize {
        if self.area.uses_element_address() {
            self.start + self.count.saturating_sub(1)
        } else {
            (self.start + self.count * self.area.element_size()).saturating_sub(1) * 8
        }
    }

    pub fn byte_size(&self) -> usize {
        self.count * self.area.element_size()
    }
}

pub fn validate_memory_range(range: &MemoryRange) -> Result<(), EncodeError> {
    if range.count == 0 || range.count > MAX_SECTION_SIZE {
        return Err(EncodeError::InvalidSize(range.count));
    }
    if range.area != Area::DataBlocks && range.db_number != 0 {
        return Err(EncodeError::InvalidDbNumber(range.db_number));
    }
    if range.wire_address() > 0xff_ffff || range.last_wire_address() > 0xff_ffff {
        return Err(EncodeError::AddressTooLarge(range.start));
    }
    Ok(())
}

/// The 12-byte S7ANY item address of a range.
pub fn encode_memory_address(range: &MemoryRange) -> Result<Vec<u8>, EncodeError> {
    validate_memory_range(range)?;
    let db = if range.area == Area::DataBlocks {
        range.db_number
    } else {
        0
    };
    let mut out = vec![0x12, 0x0a, 0x10, range.area.word_length()];
    out.extend_from_slice(&(range.count as u16).to_be_bytes());
    out.extend_from_slice(&db.to_be_bytes());
    out.push(range.area.code());
    out.extend_from_slice(&(range.wire_address() as u32).to_be_bytes()[1..]);
    Ok(out)
}

pub fn encode_area_read(reference: u16, range: &MemoryRange) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![READ_FUNCTION, 1];
    p.extend(encode_memory_address(range)?);
    job(reference, p)
}

pub fn encode_area_read_many(
    reference: u16,
    ranges: &[MemoryRange],
) -> Result<Vec<u8>, EncodeError> {
    if ranges.is_empty() || ranges.len() > MAX_ITEM_COUNT {
        return Err(EncodeError::InvalidSize(ranges.len()));
    }
    let mut p = vec![READ_FUNCTION, ranges.len() as u8];
    for r in ranges {
        p.extend(encode_memory_address(r)?);
    }
    job(reference, p)
}

fn item_data(range: &MemoryRange, payload: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let expected = range.byte_size();
    if payload.len() != expected {
        return Err(EncodeError::InvalidPayloadSize {
            actual: payload.len(),
            expected,
        });
    }
    let transport = range.area.data_transport_size();
    let length = if transport == OCTET_TRANSPORT_SIZE {
        payload.len()
    } else {
        payload.len() * 8
    };
    if length > MAX_SECTION_SIZE {
        return Err(EncodeError::InvalidSize(payload.len()));
    }
    let mut d = vec![0, transport];
    d.extend_from_slice(&(length as u16).to_be_bytes());
    d.extend_from_slice(payload);
    Ok(d)
}

pub fn encode_area_write(
    reference: u16,
    range: &MemoryRange,
    payload: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![WRITE_FUNCTION, 1];
    p.extend(encode_memory_address(range)?);
    let data = item_data(range, payload)?;
    encode_job(&Job {
        reference,
        parameters: p,
        data,
    })
}

/// One item of a multi-item write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteItem {
    pub range: MemoryRange,
    pub payload: Vec<u8>,
}

pub fn encode_area_write_many(reference: u16, items: &[WriteItem]) -> Result<Vec<u8>, EncodeError> {
    if items.is_empty() || items.len() > MAX_ITEM_COUNT {
        return Err(EncodeError::InvalidSize(items.len()));
    }
    let mut p = vec![WRITE_FUNCTION, items.len() as u8];
    let mut data = Vec::new();
    for (i, item) in items.iter().enumerate() {
        p.extend(encode_memory_address(&item.range)?);
        data.extend(item_data(&item.range, &item.payload)?);
        if i + 1 < items.len() && item.payload.len() % 2 != 0 {
            data.push(0);
        }
    }
    encode_job(&Job {
        reference,
        parameters: p,
        data,
    })
}

pub fn encode_db_read(
    reference: u16,
    db_number: u16,
    start: usize,
    size: usize,
) -> Result<Vec<u8>, EncodeError> {
    encode_area_read(
        reference,
        &MemoryRange {
            area: Area::DataBlocks,
            db_number,
            start,
            count: size,
        },
    )
}

pub fn encode_db_write(
    reference: u16,
    db_number: u16,
    start: usize,
    payload: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    encode_area_write(
        reference,
        &MemoryRange {
            area: Area::DataBlocks,
            db_number,
            start,
            count: payload.len(),
        },
        payload,
    )
}

fn payload_size(transport: u8, encoded: u16, offset: usize) -> Result<usize, DecodeError> {
    if transport == OCTET_TRANSPORT_SIZE {
        Ok(encoded as usize)
    } else if !encoded.is_multiple_of(8) {
        Err(DecodeError::field(
            offset,
            "response bit length is not byte aligned",
        ))
    } else {
        Ok(encoded as usize / 8)
    }
}

/// Decode the reply to a single-item read of `expected_size` bytes.
pub fn decode_area_read(
    reference: u16,
    area: Area,
    expected_size: usize,
    response: &Response,
) -> Result<Vec<u8>, DecodeError> {
    validate_response(response, reference, READ_FUNCTION)?;
    if response.parameters.len() != 2 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "expected one read response item",
        ));
    }
    if response.parameters[1] != 1 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 1,
            "expected one read response item",
        ));
    }
    if response.data.len() < 4 {
        return Err(DecodeError::UnexpectedEnd {
            offset: RESPONSE_HEADER_SIZE + 2,
            needed: 4,
            available: response.data.len(),
        });
    }
    let mut c = Cursor::new(&response.data);
    let code = c.u8()?;
    if code != 0xff {
        return Err(DecodeError::remote(
            RESPONSE_HEADER_SIZE + 2,
            format!("read item failed with code {code}"),
        ));
    }
    let transport = c.u8()?;
    let compatible = area.uses_element_address() && transport == BYTE_TRANSPORT_SIZE;
    if transport != area.data_transport_size() && !compatible {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 3,
            format!("unexpected read transport size {transport}"),
        ));
    }
    let encoded = c.u16()?;
    let size = if transport == OCTET_TRANSPORT_SIZE {
        encoded as usize
    } else if encoded % 8 != 0 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 4,
            "read response bit length is not byte aligned",
        ));
    } else {
        encoded as usize / 8
    };
    if size != expected_size {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 4,
            format!("expected {expected_size} response bytes, got {size}"),
        ));
    }
    let payload = c.bytes(size)?.to_vec();
    c.finish()?;
    Ok(payload)
}

fn validate_item_parameters(
    response: &Response,
    reference: u16,
    function: u8,
    count: usize,
) -> Result<(), DecodeError> {
    validate_response(response, reference, function)?;
    if response.parameters.len() != 2 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "expected two-byte item response parameters",
        ));
    }
    let actual = response.parameters[1] as usize;
    if actual != count {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 1,
            format!("expected {count} response items, got {actual}"),
        ));
    }
    Ok(())
}

/// The result of one item of a multi-item read: its bytes or the PLC's return code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadItemResult {
    Success(Vec<u8>),
    Failure(u8),
}

/// Decode a multi-item read reply; every position is kept, failures included.
pub fn decode_area_read_many(
    reference: u16,
    ranges: &[MemoryRange],
    response: &Response,
) -> Result<Vec<ReadItemResult>, DecodeError> {
    if ranges.is_empty() || ranges.len() > MAX_ITEM_COUNT {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            format!("invalid expected item count {}", ranges.len()),
        ));
    }
    validate_item_parameters(response, reference, READ_FUNCTION, ranges.len())?;
    let mut c = Cursor::new(&response.data);
    let mut results = Vec::with_capacity(ranges.len());
    for (i, range) in ranges.iter().enumerate() {
        let item_offset = RESPONSE_HEADER_SIZE + 2 + c.offset();
        let code = c.u8()?;
        let transport = c.u8()?;
        let encoded = c.u16()?;
        let size = payload_size(transport, encoded, item_offset + 2)?;
        let payload = c.bytes(size)?.to_vec();
        if i + 1 < ranges.len() && size % 2 != 0 {
            c.u8()?;
        }
        if code == 0xff {
            let compatible = range.area.uses_element_address() && transport == BYTE_TRANSPORT_SIZE;
            if transport != range.area.data_transport_size() && !compatible {
                return Err(DecodeError::field(
                    item_offset + 1,
                    format!("unexpected read transport size {transport}"),
                ));
            }
            let expected = range.byte_size();
            if size != expected {
                return Err(DecodeError::field(
                    item_offset + 2,
                    format!("expected {expected} response bytes, got {size}"),
                ));
            }
            results.push(ReadItemResult::Success(payload));
        } else {
            results.push(ReadItemResult::Failure(code));
        }
    }
    c.finish()?;
    Ok(results)
}

/// The result of one item of a multi-item write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteItemResult {
    Success,
    Failure(u8),
}

pub fn decode_area_write_many(
    reference: u16,
    count: usize,
    response: &Response,
) -> Result<Vec<WriteItemResult>, DecodeError> {
    if count == 0 || count > MAX_ITEM_COUNT {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            format!("invalid expected item count {count}"),
        ));
    }
    validate_item_parameters(response, reference, WRITE_FUNCTION, count)?;
    let mut c = Cursor::new(&response.data);
    let mut results = Vec::with_capacity(count);
    for _ in 0..count {
        let code = c.u8()?;
        results.push(if code == 0xff {
            WriteItemResult::Success
        } else {
            WriteItemResult::Failure(code)
        });
    }
    c.finish()?;
    Ok(results)
}

/// Decode a single-item write acknowledgement.
pub fn decode_area_write(reference: u16, response: &Response) -> Result<(), DecodeError> {
    validate_response(response, reference, WRITE_FUNCTION)?;
    if response.parameters.len() != 2 || response.parameters[1] != 1 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "expected one write response item",
        ));
    }
    if response.data.len() != 1 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 2,
            "write item was not acknowledged",
        ));
    }
    let code = response.data[0];
    if code != 0xff {
        return Err(DecodeError::remote(
            RESPONSE_HEADER_SIZE + 2,
            format!("write item failed with code {code}"),
        ));
    }
    Ok(())
}
