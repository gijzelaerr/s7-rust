//! Block services: listing, block information, upload, download, delete and insert.

use crate::cursor::Cursor;
use crate::error::{DecodeError, EncodeError};
use crate::s7::{self, JOB_HEADER_SIZE, OCTET_TRANSPORT_SIZE, RESPONSE_HEADER_SIZE, Response};
use crate::userdata::{self, BLOCKS_GROUP, START_FUNCTION};

pub const LIST_BLOCKS: u8 = 0x01;
pub const LIST_BLOCKS_OF_TYPE: u8 = 0x02;
pub const BLOCK_INFO: u8 = 0x03;
pub const START_UPLOAD_FUNCTION: u8 = 0x1d;
pub const UPLOAD_FUNCTION: u8 = 0x1e;
pub const END_UPLOAD_FUNCTION: u8 = 0x1f;
pub const REQUEST_DOWNLOAD_FUNCTION: u8 = 0x1a;
pub const DOWNLOAD_FUNCTION: u8 = 0x1b;
pub const DOWNLOAD_ENDED_FUNCTION: u8 = 0x1c;

/// A program block type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockType {
    OB,
    DB,
    SDB,
    FC,
    SFC,
    FB,
    SFB,
}

impl BlockType {
    pub const ALL: [BlockType; 7] = [
        BlockType::OB,
        BlockType::DB,
        BlockType::SDB,
        BlockType::FC,
        BlockType::SFC,
        BlockType::FB,
        BlockType::SFB,
    ];

    pub fn code(self) -> u8 {
        match self {
            BlockType::OB => 0x38,
            BlockType::DB => 0x41,
            BlockType::SDB => 0x42,
            BlockType::FC => 0x43,
            BlockType::SFC => 0x44,
            BlockType::FB => 0x45,
            BlockType::SFB => 0x46,
        }
    }

    pub fn from_code(code: u8) -> Option<BlockType> {
        BlockType::ALL.into_iter().find(|t| t.code() == code)
    }

    /// The compact block-header subtype.
    pub fn sub_code(self) -> u8 {
        match self {
            BlockType::OB => 0x08,
            BlockType::DB => 0x0a,
            BlockType::SDB => 0x0b,
            BlockType::FC => 0x0c,
            BlockType::SFC => 0x0d,
            BlockType::FB => 0x0e,
            BlockType::SFB => 0x0f,
        }
    }

    /// `ob`, `db`, `sdb`, `fc`, `sfc`, `fb` or `sfb`.
    pub fn from_name(name: &str) -> Option<BlockType> {
        Some(match name.to_ascii_lowercase().as_str() {
            "ob" => BlockType::OB,
            "db" => BlockType::DB,
            "sdb" => BlockType::SDB,
            "fc" => BlockType::FC,
            "sfc" => BlockType::SFC,
            "fb" => BlockType::FB,
            "sfb" => BlockType::SFB,
            _ => return None,
        })
    }
}

fn digit(value: usize, divisor: usize) -> u8 {
    ((value / divisor) % 10) as u8 + 0x30
}

/// Five ASCII decimal digits.
pub fn decimal5(value: usize) -> Result<[u8; 5], EncodeError> {
    if value > 99_999 {
        return Err(EncodeError::InvalidSize(value));
    }
    Ok([
        digit(value, 10_000),
        digit(value, 1000),
        digit(value, 100),
        digit(value, 10),
        digit(value, 1),
    ])
}

/// Six ASCII decimal digits.
pub fn decimal6(value: usize) -> Result<[u8; 6], EncodeError> {
    if value > 999_999 {
        return Err(EncodeError::InvalidSize(value));
    }
    Ok([
        digit(value, 100_000),
        digit(value, 10_000),
        digit(value, 1000),
        digit(value, 100),
        digit(value, 10),
        digit(value, 1),
    ])
}

/// The number of blocks of each type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockCounts {
    pub ob: u16,
    pub fb: u16,
    pub fc: u16,
    pub sfb: u16,
    pub sfc: u16,
    pub db: u16,
    pub sdb: u16,
}

pub fn encode_list_blocks(reference: u16) -> Result<Vec<u8>, EncodeError> {
    userdata::encode_header(
        reference,
        &userdata::parameters(BLOCKS_GROUP, LIST_BLOCKS, 0, false),
        &[0x0a, 0, 0, 0],
    )
}

pub fn encode_list_blocks_of_type(
    reference: u16,
    block_type: BlockType,
) -> Result<Vec<u8>, EncodeError> {
    userdata::encode_header(
        reference,
        &userdata::parameters(BLOCKS_GROUP, LIST_BLOCKS_OF_TYPE, 0, false),
        &[0xff, OCTET_TRANSPORT_SIZE, 0, 2, 0x30, block_type.code()],
    )
}

pub fn encode_get_block_info(
    reference: u16,
    block_type: BlockType,
    number: usize,
) -> Result<Vec<u8>, EncodeError> {
    let digits = decimal5(number)?;
    let mut d = vec![0xff, OCTET_TRANSPORT_SIZE, 0, 8, 0x30, block_type.code()];
    d.extend_from_slice(&digits);
    d.push(0x41);
    userdata::encode_header(
        reference,
        &userdata::parameters(BLOCKS_GROUP, BLOCK_INFO, 0, false),
        &d,
    )
}

/// Decode the 28-byte block-count payload: seven `0x30 TYPE COUNT` entries, each type once.
pub fn decode_block_counts(payload: &[u8]) -> Result<BlockCounts, DecodeError> {
    if payload.len() != 28 {
        return Err(DecodeError::field(
            0,
            format!(
                "block-count response must contain 28 bytes, got {}",
                payload.len()
            ),
        ));
    }
    let mut c = Cursor::new(payload);
    let mut result = BlockCounts::default();
    let mut seen = Vec::new();
    for _ in 0..7 {
        if c.u8()? != 0x30 {
            return Err(DecodeError::field(
                c.offset() - 1,
                "invalid block-count prefix",
            ));
        }
        let code = c.u8()?;
        let count = c.u16()?;
        let Some(block_type) = BlockType::from_code(code) else {
            return Err(DecodeError::field(
                c.offset() - 3,
                format!("unknown block type {code}"),
            ));
        };
        if seen.contains(&code) {
            return Err(DecodeError::field(
                c.offset() - 3,
                format!("duplicate block-count type {code}"),
            ));
        }
        seen.push(code);
        match block_type {
            BlockType::OB => result.ob = count,
            BlockType::DB => result.db = count,
            BlockType::SDB => result.sdb = count,
            BlockType::FC => result.fc = count,
            BlockType::SFC => result.sfc = count,
            BlockType::FB => result.fb = count,
            BlockType::SFB => result.sfb = count,
        }
    }
    c.finish()?;
    Ok(result)
}

/// One entry of a block list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockEntry {
    pub number: u16,
    pub flags: u8,
    pub language: u8,
}

pub fn decode_block_entries(payload: &[u8]) -> Result<Vec<BlockEntry>, DecodeError> {
    if !payload.len().is_multiple_of(4) {
        return Err(DecodeError::field(
            0,
            "block-list payload is not aligned to four-byte entries",
        ));
    }
    Ok(payload
        .as_chunks::<4>()
        .0
        .iter()
        .map(|e| BlockEntry {
            number: u16::from_be_bytes([e[0], e[1]]),
            flags: e[2],
            language: e[3],
        })
        .collect())
}

/// Block metadata (the 78-byte block-info payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockInfo {
    /// The outer response field at payload offset 1.
    pub block_type: u8,
    /// The compact block-header subtype at payload offset 11.
    pub sub_block_type: u8,
    pub number: u16,
    pub language: u8,
    pub flags: u8,
    pub mc7_size: u16,
    pub load_size: u32,
    pub local_data_size: u16,
    pub sbb_size: u16,
    pub checksum: u16,
    pub version: u8,
    pub code_date_raw: Vec<u8>,
    pub interface_date_raw: Vec<u8>,
    pub author: String,
    pub family: String,
    pub name: String,
}

fn fixed_ascii(data: &[u8], offset: usize, length: usize) -> Result<String, DecodeError> {
    let field = Cursor::at(data, offset).bytes(length)?;
    let end = field
        .iter()
        .rposition(|&b| b != 0 && b != 0x20)
        .map_or(0, |i| i + 1);
    Ok(field[..end].iter().map(|&b| b as char).collect())
}

pub fn decode_block_info(payload: &[u8]) -> Result<BlockInfo, DecodeError> {
    if payload.len() < 78 {
        return Err(DecodeError::UnexpectedEnd {
            offset: 0,
            needed: 78,
            available: payload.len(),
        });
    }
    if payload.len() > 78 {
        return Err(DecodeError::TrailingBytes {
            offset: 78,
            count: payload.len() - 78,
        });
    }
    let w = |o: usize| u16::from_be_bytes([payload[o], payload[o + 1]]);
    Ok(BlockInfo {
        block_type: payload[1],
        sub_block_type: payload[11],
        flags: payload[9],
        language: payload[10],
        number: w(12),
        load_size: u32::from_be_bytes([payload[14], payload[15], payload[16], payload[17]]),
        sbb_size: w(34),
        local_data_size: w(38),
        mc7_size: w(40),
        code_date_raw: payload[22..28].to_vec(),
        interface_date_raw: payload[28..34].to_vec(),
        author: fixed_ascii(payload, 42, 8)?,
        family: fixed_ascii(payload, 50, 8)?,
        name: fixed_ascii(payload, 58, 8)?,
        version: payload[66],
        checksum: w(68),
    })
}

fn address(block_type: BlockType, number: usize, suffix: u8) -> Result<Vec<u8>, EncodeError> {
    let mut v = vec![0x5f, 0x30, block_type.code()];
    v.extend_from_slice(&decimal5(number)?);
    v.push(suffix);
    Ok(v)
}

pub fn encode_start_upload(
    reference: u16,
    block_type: BlockType,
    number: usize,
) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![START_UPLOAD_FUNCTION, 0, 0, 0, 0, 0, 0, 0, 9];
    p.extend(address(block_type, number, 0x41)?);
    s7::job(reference, p)
}

pub fn encode_upload(reference: u16, upload_id: u8) -> Result<Vec<u8>, EncodeError> {
    s7::job(
        reference,
        vec![UPLOAD_FUNCTION, 0, 0, 0, 0, 0, 0, upload_id],
    )
}

pub fn encode_end_upload(reference: u16, upload_id: u8) -> Result<Vec<u8>, EncodeError> {
    s7::job(
        reference,
        vec![END_UPLOAD_FUNCTION, 0, 0, 0, 0, 0, 0, upload_id],
    )
}

/// The reply to start upload: the upload id and, in the 16-byte form, the block length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartUpload {
    pub upload_id: u8,
    pub load_size: Option<usize>,
}

pub fn decode_start_upload(
    reference: u16,
    response: &Response,
) -> Result<StartUpload, DecodeError> {
    s7::validate_response(response, reference, START_UPLOAD_FUNCTION)?;
    let p = &response.parameters;
    if p.len() != 8 && p.len() != 16 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "start-upload response must contain 8 or 16 parameter bytes",
        ));
    }
    if !response.data.is_empty() {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "start-upload response must not contain data",
        ));
    }
    let upload_id = p[7];
    let load_size = if p.len() >= 16 {
        let mut value = 0usize;
        for (i, &b) in p[11..16].iter().enumerate() {
            if !b.is_ascii_digit() {
                return Err(DecodeError::field(
                    RESPONSE_HEADER_SIZE + 11 + i,
                    "expected an ASCII decimal digit",
                ));
            }
            value = value * 10 + usize::from(b - 0x30);
        }
        Some(value)
    } else {
        None
    };
    Ok(StartUpload {
        upload_id,
        load_size,
    })
}

/// One upload fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadFragment {
    pub is_last: bool,
    pub data: Vec<u8>,
}

pub fn decode_upload_fragment(
    reference: u16,
    response: &Response,
) -> Result<UploadFragment, DecodeError> {
    s7::validate_response(response, reference, UPLOAD_FUNCTION)?;
    if response.parameters.len() != 2 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "upload response parameters must contain two bytes",
        ));
    }
    let more = response.parameters[1];
    if more != 0 && more != 1 {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 1,
            "invalid upload continuation flag",
        ));
    }
    let mut c = Cursor::new(&response.data);
    let declared = c.u16()? as usize;
    let marker = c.u16()?;
    if marker != 0x00fb {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 4,
            "invalid upload data marker",
        ));
    }
    if declared + 4 != response.data.len() {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE + 2,
            "upload data length does not match its section",
        ));
    }
    let data = c.bytes(declared)?.to_vec();
    c.finish()?;
    Ok(UploadFragment {
        is_last: more == 0,
        data,
    })
}

pub fn decode_end_upload(reference: u16, response: &Response) -> Result<(), DecodeError> {
    s7::validate_response(response, reference, END_UPLOAD_FUNCTION)?;
    if response.parameters.len() != 1 || !response.data.is_empty() {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "invalid end-upload response",
        ));
    }
    Ok(())
}

fn pi_service(
    reference: u16,
    block_type: BlockType,
    number: usize,
    suffix: u8,
    name: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![
        START_FUNCTION,
        0,
        0,
        0,
        0,
        0,
        0,
        0xfd,
        0,
        10,
        1,
        0,
        0x30,
        block_type.code(),
    ];
    p.extend_from_slice(&decimal5(number)?);
    p.push(suffix);
    p.push(5);
    p.extend_from_slice(name);
    s7::job(reference, p)
}

pub fn encode_delete_block(
    reference: u16,
    block_type: BlockType,
    number: usize,
) -> Result<Vec<u8>, EncodeError> {
    pi_service(reference, block_type, number, 0x42, b"_DELE")
}

pub fn encode_insert_block(
    reference: u16,
    block_type: BlockType,
    number: usize,
) -> Result<Vec<u8>, EncodeError> {
    pi_service(reference, block_type, number, 0x50, b"_INSE")
}

pub fn encode_compress(reference: u16) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![START_FUNCTION, 0, 0, 0, 0, 0, 0, 0xfd, 0, 0, 5];
    p.extend_from_slice(b"_GARB");
    s7::job(reference, p)
}

pub fn encode_copy_ram_to_rom(reference: u16) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![START_FUNCTION, 0, 0, 0, 0, 0, 0, 0xfd, 0, 2, 0x45, 0x50, 5];
    p.extend_from_slice(b"_MODU");
    s7::job(reference, p)
}

/// Check that a PLC-sent download job (request download, download block, download ended)
/// names this block and carries no data.
pub fn validate_download_service_request(
    job: &s7::Job,
    function: u8,
    block_type: BlockType,
    number: usize,
) -> Result<(), DecodeError> {
    if number > 99_999 {
        return Err(DecodeError::field(
            0,
            format!("download block number {number} exceeds five digits"),
        ));
    }
    let mut expected = vec![
        function,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        9,
        0x5f,
        0x30,
        block_type.code(),
    ];
    expected.extend_from_slice(&[
        digit(number, 10_000),
        digit(number, 1000),
        digit(number, 100),
        digit(number, 10),
        digit(number, 1),
    ]);
    expected.push(0x50);
    if job.parameters != expected {
        return Err(DecodeError::field(
            JOB_HEADER_SIZE,
            "invalid PLC download service parameters or block address",
        ));
    }
    if !job.data.is_empty() {
        return Err(DecodeError::field(
            JOB_HEADER_SIZE + job.parameters.len(),
            "PLC download service request must not contain data",
        ));
    }
    Ok(())
}

pub fn encode_request_download(
    reference: u16,
    block_type: BlockType,
    number: usize,
    load_size: usize,
    mc7_size: usize,
) -> Result<Vec<u8>, EncodeError> {
    let mut p = vec![REQUEST_DOWNLOAD_FUNCTION, 0, 1, 0, 0, 0, 0, 0, 9];
    p.extend(address(block_type, number, 0x50)?);
    p.extend_from_slice(&[0x0d, 0x31]);
    p.extend_from_slice(&decimal6(load_size)?);
    p.extend_from_slice(&decimal6(mc7_size)?);
    s7::job(reference, p)
}

pub fn decode_request_download_ack(reference: u16, response: &Response) -> Result<(), DecodeError> {
    s7::validate_response(response, reference, REQUEST_DOWNLOAD_FUNCTION)?;
    if response.parameters.len() != 1 || !response.data.is_empty() {
        return Err(DecodeError::field(
            RESPONSE_HEADER_SIZE,
            "invalid request-download acknowledgement",
        ));
    }
    Ok(())
}

/// The client's ACK_DATA answer to the PLC's download-block job.
pub fn encode_download_fragment_response(
    reference: u16,
    is_last: bool,
    payload: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut data = (payload.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(&[0, 0xfb]);
    data.extend_from_slice(payload);
    s7::encode_ack_data(
        reference,
        &[DOWNLOAD_FUNCTION, if is_last { 0 } else { 1 }],
        &data,
    )
}

pub fn encode_download_ended_response(reference: u16) -> Result<Vec<u8>, EncodeError> {
    s7::encode_ack_data(reference, &[DOWNLOAD_ENDED_FUNCTION], &[])
}

const COMPACT_HEADER_SIZE: usize = 36;
const BLOCK_FOOTER_SIZE: usize = 56;

/// Read block information from a whole block as [`crate::Client::full_upload`] returns it, without a
/// PLC (native Snap7's `Cli_GetPgBlockInfo`): the 36-byte compact header, whose load size must equal
/// the block's length, the MC7 code and the 56-byte footer with the author, family and name.
///
/// `block_type` and `sub_block_type` are both the header's sub-block type (0x0A for a DB), as Snap7
/// reports it; `checksum` and `version` are 0, as Snap7 leaves them; the dates are the header's 6
/// bytes (milliseconds, days since 1984), as in [`decode_block_info`].
pub fn decode_pg_block_info(block: &[u8]) -> Result<BlockInfo, DecodeError> {
    if block.len() < COMPACT_HEADER_SIZE {
        return Err(DecodeError::UnexpectedEnd {
            offset: 0,
            needed: COMPACT_HEADER_SIZE,
            available: block.len(),
        });
    }
    let word = |i: usize| u16::from_be_bytes([block[i], block[i + 1]]);
    let load = u32::from_be_bytes([block[8], block[9], block[10], block[11]]);
    if load as usize != block.len() {
        return Err(DecodeError::field(
            8,
            format!(
                "block header gives a load size of {load} for {} bytes",
                block.len()
            ),
        ));
    }
    let mc7 = word(34);
    if COMPACT_HEADER_SIZE + mc7 as usize + BLOCK_FOOTER_SIZE > block.len() {
        return Err(DecodeError::field(
            34,
            format!("MC7 code of {mc7} bytes leaves no room for the footer"),
        ));
    }
    let footer = block.len() - BLOCK_FOOTER_SIZE;
    Ok(BlockInfo {
        block_type: block[5],
        sub_block_type: block[5],
        number: word(6),
        language: block[4],
        flags: block[3],
        mc7_size: mc7,
        load_size: load,
        local_data_size: word(32),
        sbb_size: word(28),
        checksum: 0,
        version: 0,
        code_date_raw: block[16..22].to_vec(),
        interface_date_raw: block[22..28].to_vec(),
        author: fixed_ascii(block, footer + 20, 8)?,
        family: fixed_ascii(block, footer + 28, 8)?,
        name: fixed_ascii(block, footer + 36, 8)?,
    })
}
