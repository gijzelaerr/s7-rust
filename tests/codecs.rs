//! Byte-exact checks of request encoders and reply decoders (the wider check is the
//! s7-lean conformance corpus, run by CI through the decoder oracle).

use s7::Area;
use s7::BlockType;
use s7::internal::blocks;
use s7::internal::pdu::{self, MemoryRange};
use s7::internal::{hex, transport, userdata};

#[test]
fn db_read_request() {
    let r = pdu::encode_db_read(8, 1, 0, 1).unwrap();
    assert_eq!(
        hex::encode(&r),
        "320100000008000e00000401120a10020001000184000000"
    );
}

#[test]
fn counter_ranges_use_element_addresses() {
    let range = MemoryRange {
        area: Area::Counters,
        db_number: 0,
        start: 5,
        count: 2,
    };
    let r = pdu::encode_area_read(1, &range).unwrap();
    assert_eq!(&r[r.len() - 6..], &[0x00, 0x00, 0x1c, 0x00, 0x00, 0x05]);
    assert!(
        pdu::encode_area_read(
            1,
            &MemoryRange {
                area: Area::Markers,
                db_number: 3,
                start: 0,
                count: 1
            }
        )
        .is_err()
    );
}

#[test]
fn read_reply_round_trip() {
    let reply = hex::decode("3203000000010002000800000401ff04002011223344").unwrap();
    let response = pdu::decode_response(&reply).unwrap();
    assert_eq!(
        pdu::decode_area_read(1, Area::DataBlocks, 4, &response).unwrap(),
        vec![0x11, 0x22, 0x33, 0x44]
    );
    assert!(
        pdu::decode_area_read(2, Area::DataBlocks, 4, &response).is_err(),
        "wrong reference"
    );
    assert!(
        pdu::decode_area_read(1, Area::DataBlocks, 3, &response).is_err(),
        "wrong size"
    );
    assert!(
        pdu::decode_response(&reply[..reply.len() - 1]).is_err(),
        "truncated"
    );
}

#[test]
fn block_requests() {
    let r = blocks::encode_get_block_info(1, BlockType::OB, 0).unwrap();
    assert_eq!(
        hex::encode(&r),
        "3207000000010008000c0001120411430300ff0900083038303030303041"
    );
    assert!(blocks::encode_start_upload(1, BlockType::DB, 100_000).is_err());
}

#[test]
fn clock_round_trip() {
    let t = userdata::decode_plc_date_time(&hex::decode("00199001010000000001").unwrap()).unwrap();
    assert_eq!((t.year, t.month, t.day, t.weekday), (1990, 1, 1, 1));
    assert_eq!(
        hex::encode(&userdata::encode_plc_date_time(&t).unwrap()),
        "00199001010000000001"
    );
}

#[test]
fn password_encoding() {
    // python-snap7's encode_password("secret")
    let e = userdata::encode_password("secret").unwrap();
    assert_eq!(hex::encode(&e), "2630101720365543");
    assert!(userdata::encode_password("toolongpw").is_err());
}

#[test]
fn connection_request() {
    let cr =
        transport::encode_connection_request(1, 0x0100, &transport::Tsap::Word(0x0102), 0x0a, None);
    assert_eq!(hex::encode(&cr), "11e00000000100c1020100c2020102c0010a");
    let cc = hex::decode("11d00000000100c0010ac1020100c2020102").unwrap();
    let confirm = transport::decode_connection_confirm(&cc).unwrap();
    assert_eq!(confirm.tpdu_size, Some(1024));
}
