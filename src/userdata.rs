//! USER_DATA services: SZL, clock, session password and PLC control (start/stop).

use crate::cursor::Cursor;
use crate::error::{DecodeError, EncodeError};
use crate::s7::{
    self, JOB_HEADER_SIZE, JOB_TYPE, MAX_SECTION_SIZE, OCTET_TRANSPORT_SIZE, PROTOCOL_ID, Response,
    USER_DATA_TYPE,
};

pub const REQUEST_METHOD: u8 = 0x11;
pub const RESPONSE_METHOD: u8 = 0x12;
pub const REQUEST_TYPE: u8 = 0x40;
pub const RESPONSE_TYPE: u8 = 0x80;
pub const BLOCKS_GROUP: u8 = 0x03;
pub const SZL_GROUP: u8 = 0x04;
pub const SECURITY_GROUP: u8 = 0x05;
pub const CLOCK_GROUP: u8 = 0x07;
pub const READ_SZL: u8 = 0x01;
pub const READ_CLOCK: u8 = 0x01;
pub const SET_CLOCK: u8 = 0x02;
pub const ENTER_PASSWORD: u8 = 0x01;
pub const CLEAR_PASSWORD: u8 = 0x02;
pub const START_FUNCTION: u8 = 0x28;
pub const STOP_FUNCTION: u8 = 0x29;

/// A decoded USER_DATA response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDataResponse {
    pub reference: u16,
    pub group: u8,
    pub subfunction: u8,
    pub sequence: u8,
    pub data_unit_reference: u8,
    pub has_more_data: bool,
    pub error: u16,
    pub return_code: u8,
    pub transport_size: u8,
    pub payload: Vec<u8>,
}

/// The empty null-data acknowledgement native Snap7 sends for set clock and the password services.
pub fn supports_null_acknowledgement(group: u8, subfunction: u8) -> bool {
    (group == CLOCK_GROUP && subfunction == SET_CLOCK)
        || (group == SECURITY_GROUP
            && (subfunction == ENTER_PASSWORD || subfunction == CLEAR_PASSWORD))
}

/// The payload of a single-response service; a continuation flag is an error.
pub fn require_complete(response: &UserDataResponse) -> Result<Vec<u8>, DecodeError> {
    if response.has_more_data {
        Err(DecodeError::field(
            19,
            "unexpected USER_DATA continuation for single-response service",
        ))
    } else {
        Ok(response.payload.clone())
    }
}

/// Encode a USER_DATA PDU with the given sections.
pub fn encode_header(
    reference: u16,
    parameters: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, EncodeError> {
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
    let mut out = vec![PROTOCOL_ID, USER_DATA_TYPE, 0, 0];
    out.extend_from_slice(&reference.to_be_bytes());
    out.extend_from_slice(&(parameters.len() as u16).to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(parameters);
    out.extend_from_slice(data);
    Ok(out)
}

/// Decode a USER_DATA request as a client sends it (job layout, type 7).
pub fn decode_request(pdu: &[u8]) -> Result<s7::Job, DecodeError> {
    if pdu.len() < 2 {
        return Err(DecodeError::UnexpectedEnd {
            offset: 0,
            needed: 2,
            available: pdu.len(),
        });
    }
    if pdu[1] != USER_DATA_TYPE {
        return Err(DecodeError::field(
            1,
            format!("expected S7 USER_DATA, got {}", pdu[1]),
        ));
    }
    let mut copy = pdu.to_vec();
    copy[1] = JOB_TYPE;
    s7::decode_job(&copy)
}

/// The request parameter section: 8 bytes for a first request, 12 for a continuation.
pub fn parameters(group: u8, subfunction: u8, sequence: u8, continuation: bool) -> Vec<u8> {
    if continuation {
        vec![
            0,
            1,
            0x12,
            0x08,
            RESPONSE_METHOD,
            REQUEST_TYPE | group,
            subfunction,
            sequence,
            0,
            0,
            0,
            0,
        ]
    } else {
        vec![
            0,
            1,
            0x12,
            0x04,
            REQUEST_METHOD,
            REQUEST_TYPE | group,
            subfunction,
            sequence,
        ]
    }
}

const NULL_DATA: [u8; 4] = [0x0a, 0, 0, 0];

pub fn encode_read_szl(reference: u16, id: u16, index: u16) -> Result<Vec<u8>, EncodeError> {
    let mut d = vec![0xff, OCTET_TRANSPORT_SIZE, 0, 4];
    d.extend_from_slice(&id.to_be_bytes());
    d.extend_from_slice(&index.to_be_bytes());
    encode_header(reference, &parameters(SZL_GROUP, READ_SZL, 0, false), &d)
}

pub fn encode_read_szl_continuation(reference: u16, sequence: u8) -> Result<Vec<u8>, EncodeError> {
    encode_header(
        reference,
        &parameters(SZL_GROUP, READ_SZL, sequence, true),
        &NULL_DATA,
    )
}

/// A continuation request of any segmented USER_DATA service.
pub fn encode_continuation(
    reference: u16,
    group: u8,
    subfunction: u8,
    sequence: u8,
) -> Result<Vec<u8>, EncodeError> {
    encode_header(
        reference,
        &parameters(group, subfunction, sequence, true),
        &NULL_DATA,
    )
}

pub fn encode_read_clock(reference: u16) -> Result<Vec<u8>, EncodeError> {
    encode_header(
        reference,
        &parameters(CLOCK_GROUP, READ_CLOCK, 0, false),
        &NULL_DATA,
    )
}

pub fn encode_set_clock(reference: u16, payload: &[u8]) -> Result<Vec<u8>, EncodeError> {
    if payload.len() != 10 {
        return Err(EncodeError::InvalidPayloadSize {
            actual: payload.len(),
            expected: 10,
        });
    }
    let mut d = vec![0xff, OCTET_TRANSPORT_SIZE, 0, 10];
    d.extend_from_slice(payload);
    encode_header(reference, &parameters(CLOCK_GROUP, SET_CLOCK, 0, false), &d)
}

pub fn encode_set_password(
    reference: u16,
    encoded_password: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    if encoded_password.len() != 8 {
        return Err(EncodeError::InvalidPayloadSize {
            actual: encoded_password.len(),
            expected: 8,
        });
    }
    let mut d = vec![0xff, OCTET_TRANSPORT_SIZE, 0, 8];
    d.extend_from_slice(encoded_password);
    encode_header(
        reference,
        &parameters(SECURITY_GROUP, ENTER_PASSWORD, 0, false),
        &d,
    )
}

pub fn encode_clear_password(reference: u16) -> Result<Vec<u8>, EncodeError> {
    encode_header(
        reference,
        &parameters(SECURITY_GROUP, CLEAR_PASSWORD, 0, false),
        &NULL_DATA,
    )
}

fn group_mismatch(type_group: u8, parameters: &[u8], data: &[u8]) -> DecodeError {
    let mismatch = DecodeError::field(
        JOB_HEADER_SIZE + 5,
        "unexpected USER_DATA type or function group",
    );
    let refusal = (|| -> Result<(u16, u8, u8, u16), DecodeError> {
        let mut p = Cursor::at(parameters, 9);
        let last = p.u8()?;
        let error = p.u16()?;
        p.finish()?;
        let mut d = Cursor::new(data);
        let code = d.u8()?;
        d.u8()?;
        let length = d.u16()?;
        d.finish()?;
        Ok((error, last, code, length))
    })();
    match refusal {
        Ok((error, last, code, length))
            if type_group & 0xf0 == RESPONSE_TYPE
                && last == 0
                && error != 0
                && code != 0xff
                && length == 0 =>
        {
            DecodeError::plc(error)
        }
        _ => mismatch,
    }
}

/// Decode a USER_DATA response to a request with this reference, group and subfunction.
pub fn decode_response(
    expected_reference: u16,
    expected_group: u8,
    expected_subfunction: u8,
    pdu: &[u8],
) -> Result<UserDataResponse, DecodeError> {
    let mut c = Cursor::new(pdu);
    let protocol = c.u8()?;
    if protocol != PROTOCOL_ID {
        return Err(DecodeError::field(
            0,
            format!("expected S7 protocol ID 0x32, got {protocol}"),
        ));
    }
    let pdu_type = c.u8()?;
    if pdu_type != USER_DATA_TYPE {
        return Err(DecodeError::field(
            1,
            format!("expected S7 USER_DATA response, got {pdu_type}"),
        ));
    }
    c.u16()?;
    let reference = c.u16()?;
    if reference != expected_reference {
        return Err(DecodeError::field(
            4,
            format!("expected PDU reference {expected_reference}, got {reference}"),
        ));
    }
    let parameter_length = c.u16()? as usize;
    let data_length = c.u16()? as usize;
    let expected_size = JOB_HEADER_SIZE + parameter_length + data_length;
    if pdu.len() != expected_size {
        return Err(DecodeError::field(
            6,
            format!(
                "S7 section lengths require {expected_size} bytes, got {}",
                pdu.len()
            ),
        ));
    }
    if parameter_length != 12 {
        return Err(DecodeError::field(
            JOB_HEADER_SIZE,
            format!("USER_DATA response parameters must be 12 bytes, got {parameter_length}"),
        ));
    }
    let parameters = c.bytes(parameter_length)?;
    let data = c.bytes(data_length)?;
    c.finish()?;
    let mut p = Cursor::new(parameters);
    if p.bytes(3)? != [0, 1, 0x12] {
        return Err(DecodeError::field(
            JOB_HEADER_SIZE,
            "invalid USER_DATA parameter header",
        ));
    }
    if p.u8()? != 8 {
        return Err(DecodeError::field(
            JOB_HEADER_SIZE + 3,
            "invalid USER_DATA response parameter length",
        ));
    }
    if p.u8()? != RESPONSE_METHOD {
        return Err(DecodeError::field(
            JOB_HEADER_SIZE + 4,
            "invalid USER_DATA response method",
        ));
    }
    let type_group = p.u8()?;
    if type_group & 0xf0 != RESPONSE_TYPE || type_group & 0x0f != expected_group {
        return Err(group_mismatch(type_group, parameters, data));
    }
    let subfunction = p.u8()?;
    if subfunction != expected_subfunction {
        return Err(DecodeError::field(
            JOB_HEADER_SIZE + 6,
            "unexpected USER_DATA subfunction",
        ));
    }
    let sequence = p.u8()?;
    let data_unit_reference = p.u8()?;
    let last = p.u8()?;
    if last != 0 && last != 1 {
        return Err(DecodeError::field(
            JOB_HEADER_SIZE + 9,
            "invalid USER_DATA continuation flag",
        ));
    }
    let error = p.u16()?;
    p.finish()?;
    if error != 0 {
        return Err(DecodeError::plc(error));
    }
    let data_offset = JOB_HEADER_SIZE + parameter_length;
    if data.len() < 4 {
        return Err(DecodeError::UnexpectedEnd {
            offset: data_offset,
            needed: 4,
            available: data.len(),
        });
    }
    let mut d = Cursor::new(data);
    let return_code = d.u8()?;
    let transport_size = d.u8()?;
    let payload_length = d.u16()? as usize;
    let null_ack =
        return_code == 0x0a && supports_null_acknowledgement(expected_group, expected_subfunction);
    if return_code != 0xff && !null_ack {
        return Err(DecodeError::Item { code: return_code });
    }
    if null_ack {
        if transport_size != 0 || payload_length != 0 || last != 0 {
            return Err(DecodeError::field(
                data_offset,
                "USER_DATA null acknowledgement must be complete with zero transport size and payload length",
            ));
        }
    } else if transport_size != OCTET_TRANSPORT_SIZE {
        return Err(DecodeError::field(
            data_offset + 1,
            format!(
                "expected USER_DATA octet transport size {OCTET_TRANSPORT_SIZE}, got {transport_size}"
            ),
        ));
    }
    let payload = d.bytes(payload_length)?.to_vec();
    d.finish()?;
    Ok(UserDataResponse {
        reference,
        group: expected_group,
        subfunction,
        sequence,
        data_unit_reference,
        has_more_data: last != 0,
        error,
        return_code,
        transport_size,
        payload,
    })
}

/// The canonical bytes of a USER_DATA response (what a server sends).
pub fn encode_response(response: &UserDataResponse) -> Vec<u8> {
    let mut out = vec![PROTOCOL_ID, USER_DATA_TYPE, 0, 0];
    out.extend_from_slice(&response.reference.to_be_bytes());
    out.extend_from_slice(&12u16.to_be_bytes());
    out.extend_from_slice(&((4 + response.payload.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[
        0,
        1,
        0x12,
        8,
        RESPONSE_METHOD,
        RESPONSE_TYPE | response.group,
        response.subfunction,
        response.sequence,
        response.data_unit_reference,
        u8::from(response.has_more_data),
    ]);
    out.extend_from_slice(&response.error.to_be_bytes());
    out.push(response.return_code);
    out.push(response.transport_size);
    out.extend_from_slice(&(response.payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&response.payload);
    out
}

/// The PDU reference at offsets 4-5 of any S7 PDU.
pub fn decode_pdu_reference(pdu: &[u8]) -> Result<u16, DecodeError> {
    let mut c = Cursor::new(pdu);
    let protocol = c.u8()?;
    if protocol != PROTOCOL_ID {
        return Err(DecodeError::field(
            0,
            format!("expected S7 protocol ID 0x32, got {protocol}"),
        ));
    }
    c.u8()?;
    c.u16()?;
    c.u16()
}

/// The CPU's operating state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuState {
    Unknown,
    Stopped,
    Running,
}

/// A System Status List (SZL) read result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Szl {
    pub id: u16,
    pub index: u16,
    pub record_length: u16,
    pub record_count: u16,
    pub data: Vec<u8>,
}

impl Szl {
    /// The bytes python-snap7's `read_szl` returns: LENTHDR, N_DR, then the records.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.extend_from_slice(&self.record_length.to_be_bytes());
        out.extend_from_slice(&self.record_count.to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    fn validate(&self) -> Result<(), DecodeError> {
        let expected = self.record_length as usize * self.record_count as usize;
        if self.data.len() != expected {
            return Err(DecodeError::field(
                0,
                format!(
                    "SZL records require {expected} data bytes, got {}",
                    self.data.len()
                ),
            ));
        }
        Ok(())
    }
}

/// Split the first SZL fragment's payload into its id, index and the rest.
pub fn decode_szl_first(payload: &[u8]) -> Result<(u16, u16, Vec<u8>), DecodeError> {
    let mut c = Cursor::new(payload);
    let id = c.u16()?;
    let index = c.u16()?;
    Ok((id, index, c.rest().to_vec()))
}

/// Decode an assembled SZL payload (LENTHDR, N_DR, records).
pub fn decode_szl(id: u16, index: u16, payload: &[u8]) -> Result<Szl, DecodeError> {
    let mut c = Cursor::new(payload);
    let record_length = c.u16()?;
    let record_count = c.u16()?;
    let data = c.rest().to_vec();
    let expected = record_length as usize * record_count as usize;
    if data.len() != expected {
        return Err(DecodeError::field(
            4,
            format!(
                "SZL header describes {expected} data bytes, got {}",
                data.len()
            ),
        ));
    }
    Ok(Szl {
        id,
        index,
        record_length,
        record_count,
        data,
    })
}

fn ascii_field(data: &[u8], offset: usize, length: usize) -> Result<String, DecodeError> {
    let field = Cursor::at(data, offset).bytes(length)?;
    let end = field
        .iter()
        .rposition(|&b| b != 0 && b != 0x20)
        .map_or(0, |i| i + 1);
    Ok(field[..end].iter().map(|&b| b as char).collect())
}

/// Order code and firmware version (SZL 0x0011).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderCode {
    pub code: String,
    pub version: (u8, u8, u8),
}

pub fn parse_order_code(szl: &Szl) -> Result<OrderCode, DecodeError> {
    szl.validate()?;
    if szl.id != 0x0011 {
        return Err(DecodeError::field(
            0,
            format!("expected SZL 0x0011, got {}", szl.id),
        ));
    }
    if szl.record_length < 26 || szl.record_count == 0 {
        return Err(DecodeError::field(
            0,
            "order-code SZL has no compatible records",
        ));
    }
    let length = szl.record_length as usize;
    let first = &szl.data[..length];
    let code = ascii_field(first, 2, 20)?;
    let firmware = (0..szl.record_count as usize)
        .find(|&r| crate::cursor::word_at(&szl.data, r * length) == Some(0x0007));
    let offset = match firmware {
        Some(r) => r * length + length - 3,
        None => szl.data.len() - 3,
    };
    let mut c = Cursor::at(&szl.data, offset);
    Ok(OrderCode {
        code,
        version: (c.u8()?, c.u8()?, c.u8()?),
    })
}

/// CPU identification (SZL 0x001C).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuInfo {
    pub module_type_name: String,
    pub serial_number: String,
    pub as_name: String,
    pub copyright: String,
    pub module_name: String,
}

pub fn parse_cpu_info(szl: &Szl) -> Result<CpuInfo, DecodeError> {
    szl.validate()?;
    if szl.id != 0x001c {
        return Err(DecodeError::field(
            0,
            format!("expected SZL 0x001c, got {}", szl.id),
        ));
    }
    Ok(CpuInfo {
        module_type_name: ascii_field(&szl.data, 172, 32)?,
        serial_number: ascii_field(&szl.data, 138, 24)?,
        as_name: ascii_field(&szl.data, 2, 24)?,
        copyright: ascii_field(&szl.data, 104, 26)?,
        module_name: ascii_field(&szl.data, 36, 24)?,
    })
}

/// Communication processor limits (SZL 0x0131).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpInfo {
    pub max_pdu_length: u16,
    pub max_connections: u16,
    pub max_mpi_rate: u32,
    pub max_bus_rate: u32,
}

pub fn parse_cp_info(szl: &Szl) -> Result<CpInfo, DecodeError> {
    szl.validate()?;
    if szl.id != 0x0131 {
        return Err(DecodeError::field(
            0,
            format!("expected SZL 0x0131, got {}", szl.id),
        ));
    }
    let mut c = Cursor::at(&szl.data, 2);
    Ok(CpInfo {
        max_pdu_length: c.u16()?,
        max_connections: c.u16()?,
        max_mpi_rate: c.u32()?,
        max_bus_rate: c.u32()?,
    })
}

/// Protection levels (SZL 0x0232).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    pub selector_position: u16,
    pub password_level: u16,
    pub valid_protection_level: u16,
    pub mode_selector: u16,
    pub startup_selector: u16,
}

pub fn parse_protection(szl: &Szl) -> Result<Protection, DecodeError> {
    szl.validate()?;
    if szl.id != 0x0232 {
        return Err(DecodeError::field(
            0,
            format!("expected SZL 0x0232, got {}", szl.id),
        ));
    }
    let mut c = Cursor::at(&szl.data, 2);
    Ok(Protection {
        selector_position: c.u16()?,
        password_level: c.u16()?,
        valid_protection_level: c.u16()?,
        mode_selector: c.u16()?,
        startup_selector: c.u16()?,
    })
}

pub fn parse_cpu_state(szl: &Szl) -> Result<CpuState, DecodeError> {
    szl.validate()?;
    if szl.id != 0x0424 {
        return Err(DecodeError::field(
            0,
            format!("expected SZL 0x0424, got {}", szl.id),
        ));
    }
    Ok(match Cursor::at(&szl.data, 3).u8()? {
        0x08 => CpuState::Running,
        0x04 => CpuState::Stopped,
        _ => CpuState::Unknown,
    })
}

/// The PLC clock (the 10-byte S7 DATE_AND_TIME of the clock services).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlcDateTime {
    pub year: u32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub millisecond: u32,
    /// 1 = Sunday ... 7 = Saturday.
    pub weekday: u32,
}

fn bcd_encode(value: u32) -> u8 {
    ((value / 10) * 16 + value % 10) as u8
}

fn bcd_decode(offset: usize, value: u8) -> Result<u32, DecodeError> {
    let (high, low) = (value / 16, value % 16);
    if high > 9 || low > 9 {
        return Err(DecodeError::field(
            offset,
            format!("invalid BCD byte {value}"),
        ));
    }
    Ok(u32::from(high) * 10 + u32::from(low))
}

pub(crate) fn is_leap_year(year: u32) -> bool {
    year.is_multiple_of(400) || (year.is_multiple_of(4) && !year.is_multiple_of(100))
}

pub(crate) fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    }
}

impl PlcDateTime {
    /// This machine's clock in UTC.
    pub fn now_utc() -> PlcDateTime {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let days = since.as_secs() / 86400;
        let secs = since.as_secs() % 86400;
        let (year, month, day) = civil_from_days(days as i64);
        PlcDateTime {
            year: year as u32,
            month,
            day,
            hour: (secs / 3600) as u32,
            minute: (secs / 60 % 60) as u32,
            second: (secs % 60) as u32,
            millisecond: since.subsec_millis(),
            // 1970-01-01 was a Thursday (weekday 5 with 1 = Sunday).
            weekday: ((days + 4) % 7) as u32 + 1,
        }
    }

    /// This machine's clock in its local time zone.
    #[cfg(feature = "local-time")]
    pub fn now_local() -> PlcDateTime {
        use chrono::{Datelike, Timelike};
        let now = chrono::Local::now();
        PlcDateTime {
            year: now.year().unsigned_abs(),
            month: now.month(),
            day: now.day(),
            hour: now.hour(),
            minute: now.minute(),
            second: now.second(),
            // chrono counts a leap second as 1000 to 1999 ms.
            millisecond: now.timestamp_subsec_millis().min(999),
            weekday: now.weekday().number_from_sunday(),
        }
    }

    pub fn validate(&self) -> Result<(), DecodeError> {
        if !(1990..=2089).contains(&self.year) {
            return Err(DecodeError::field(
                0,
                "S7 DATE_AND_TIME year must be between 1990 and 2089",
            ));
        }
        if !(1..=12).contains(&self.month) {
            return Err(DecodeError::field(2, "month must be between 1 and 12"));
        }
        if self.day < 1 || self.day > days_in_month(self.year, self.month) {
            return Err(DecodeError::field(
                3,
                "day is invalid for the selected month",
            ));
        }
        if self.hour > 23 || self.minute > 59 || self.second > 59 {
            return Err(DecodeError::field(4, "time of day is out of range"));
        }
        if self.millisecond > 999 {
            return Err(DecodeError::field(
                7,
                "millisecond must be between 0 and 999",
            ));
        }
        if !(1..=7).contains(&self.weekday) {
            return Err(DecodeError::field(9, "weekday must be between 1 and 7"));
        }
        Ok(())
    }
}

pub fn encode_plc_date_time(value: &PlcDateTime) -> Result<Vec<u8>, DecodeError> {
    value.validate()?;
    Ok(vec![
        0,
        0x19,
        bcd_encode(value.year % 100),
        bcd_encode(value.month),
        bcd_encode(value.day),
        bcd_encode(value.hour),
        bcd_encode(value.minute),
        bcd_encode(value.second),
        bcd_encode(value.millisecond / 10),
        ((value.millisecond % 10) * 16 + value.weekday) as u8,
    ])
}

pub fn decode_plc_date_time(payload: &[u8]) -> Result<PlcDateTime, DecodeError> {
    if payload.len() != 10 {
        return Err(DecodeError::field(
            0,
            format!("clock payload must contain 10 bytes, got {}", payload.len()),
        ));
    }
    let last = payload[9];
    if last / 16 > 9 {
        return Err(DecodeError::field(9, "invalid BCD millisecond digit"));
    }
    let year_low = bcd_decode(2, payload[2])?;
    let value = PlcDateTime {
        year: if year_low < 90 {
            2000 + year_low
        } else {
            1900 + year_low
        },
        month: bcd_decode(3, payload[3])?,
        day: bcd_decode(4, payload[4])?,
        hour: bcd_decode(5, payload[5])?,
        minute: bcd_decode(6, payload[6])?,
        second: bcd_decode(7, payload[7])?,
        millisecond: bcd_decode(8, payload[8])? * 10 + u32::from(last / 16),
        weekday: u32::from(last % 16),
    };
    value.validate()?;
    Ok(value)
}

/// The 8-byte encoded session password (python-snap7's `set_session_password`).
pub fn encode_password(password: &str) -> Result<Vec<u8>, DecodeError> {
    let chars: Vec<char> = password.chars().collect();
    if chars.is_empty() || chars.len() > 8 {
        return Err(DecodeError::field(
            0,
            "S7 session password must contain between 1 and 8 ASCII characters",
        ));
    }
    let mut raw = [0x20u8; 8];
    for (i, ch) in chars.iter().enumerate() {
        if *ch as u32 > 0x7f {
            return Err(DecodeError::field(i, "S7 session password must be ASCII"));
        }
        raw[i] = *ch as u8;
    }
    let mut out = Vec::with_capacity(8);
    for i in 0..8 {
        let prior = if i < 2 { 0 } else { out[i - 2] };
        out.push(raw[i] ^ 0x55 ^ prior);
    }
    Ok(out)
}

const P_PROGRAM: &[u8] = b"P_PROGRAM";

pub fn encode_plc_stop(reference: u16) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![STOP_FUNCTION, 0, 0, 0, 0, 0, 9];
    p.extend_from_slice(P_PROGRAM);
    s7::job(reference, p)
}

pub fn encode_plc_hot_start(reference: u16) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![START_FUNCTION, 0, 0, 0, 0, 0, 0, 0xfd, 0, 0, 9];
    p.extend_from_slice(P_PROGRAM);
    s7::job(reference, p)
}

pub fn encode_plc_cold_start(reference: u16) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![START_FUNCTION, 0, 0, 0, 0, 0, 0, 0xfd, 0, 2, 0x43, 0x20, 9];
    p.extend_from_slice(P_PROGRAM);
    s7::job(reference, p)
}

/// Decode the acknowledgement of a PLC control job (start, stop, compress, copy RAM to ROM, ...).
pub fn decode_plc_control(
    reference: u16,
    function: u8,
    response: &Response,
) -> Result<(), DecodeError> {
    s7::validate_acknowledgement(response, reference, function)?;
    if response.parameters.len() != 1 && response.parameters.len() != 2 {
        return Err(DecodeError::field(
            s7::RESPONSE_HEADER_SIZE,
            "PLC control response must have one or two parameter bytes",
        ));
    }
    if !response.data.is_empty() {
        return Err(DecodeError::field(
            s7::RESPONSE_HEADER_SIZE + response.parameters.len(),
            "PLC control response must not contain data",
        ));
    }
    Ok(())
}

/// Year, month and day of a day count since 1970-01-01 (Howard Hinnant's algorithm).
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}
