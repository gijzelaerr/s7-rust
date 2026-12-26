use s7::internal::optimizer::{self, ReadItem};
use s7::tags::{Dialect, TagArea, parse_tag};
use s7::tagvalue::{Value, decode_tag, encode_tag};

#[test]
fn both_dialects_parse_to_the_same_tag() {
    let (d1, a) = parse_tag("DB1.DBX0.3:BOOL", true).unwrap();
    let (d2, b) = parse_tag("db1,x0.3", true).unwrap();
    assert_eq!((d1, d2), (Dialect::Plc4x, Dialect::NodeS7));
    assert_eq!(a, b);
    assert_eq!(a.area, TagArea::DataBlock);
    assert_eq!(a.to_plc4x(), "DB1.DBX0.3:BOOL");
    assert_eq!(a.to_nodes7().as_deref(), Some("DB1,X0.3"));
    let (_, s) = parse_tag("DB1,S10.20", true).unwrap();
    assert_eq!(s.datatype, "STRING[20]");
    assert_eq!(s.size(), Some(22));
    let (_, r) = parse_tag("DB1:10:REAL[5]", true).unwrap();
    assert_eq!((r.count, r.size()), (5, Some(20)));
    assert_eq!(r.to_nodes7(), None);
    for address in ["DB1.DBX9.4:BOOL[6]", "M9.4:BOOL[6]", "I0.0:BOOL[16]"] {
        assert_eq!(parse_tag(address, true).unwrap().1.to_plc4x(), address);
    }
}

#[test]
fn malformed_tags_are_refused() {
    for bad in [
        "DB1.DBX0.8:BOOL",
        "MW20",
        "DB1:0:INT[0]",
        "DB1.DBW0.1:INT",
        "DBx,I0",
        "M0:FOO",
        "MÄ0.0",
    ] {
        assert!(parse_tag(bad, true).is_err(), "{bad}");
    }
    assert!(parse_tag("M0:FOO", false).is_ok());
}

#[test]
fn bool_arrays_keep_the_other_bits() {
    let (_, t) = parse_tag("DB1.DBX0.6:BOOL", false).unwrap();
    let mut t = t;
    t.count = 4;
    assert_eq!(t.size(), Some(2));
    let out = encode_tag(
        &t,
        &[0x00, 0xff],
        &[
            Value::Bool(true),
            Value::Bool(false),
            Value::Bool(true),
            Value::Bool(false),
        ],
    );
    assert_eq!(out, Some(vec![0x40, 0xfd]));
    assert_eq!(
        decode_tag(&t, &[0x40, 0xfd]),
        Some(vec![
            Value::Bool(true),
            Value::Bool(false),
            Value::Bool(true),
            Value::Bool(false)
        ])
    );
}

#[test]
fn values_round_trip_byte_exact() {
    let (_, t) = parse_tag("DB1:0:INT", false).unwrap();
    assert_eq!(
        encode_tag(&t, &[0, 0], &[Value::Int(-2)]),
        Some(vec![0xff, 0xfe])
    );
    assert_eq!(encode_tag(&t, &[0, 0], &[Value::Int(40000)]), None);
    let (_, t) = parse_tag("DB1:0:STRING[4]", false).unwrap();
    assert_eq!(
        encode_tag(&t, &[0; 6], &[Value::latin1("ab").unwrap()]),
        Some(vec![4, 2, b'a', b'b', b' ', b' '])
    );
    assert_eq!(
        decode_tag(&t, &[4, 2, b'a', b'b', 0, 0]),
        Some(vec![Value::Chars(b"ab".to_vec())])
    );
    assert_eq!(decode_tag(&t, &[4, 5, b'a', b'b', 0, 0]), None);
    let (_, t) = parse_tag("DB1:0:REAL", false).unwrap();
    assert_eq!(
        encode_tag(&t, &[0; 4], &[Value::real(1.5)]),
        Some(vec![0x3f, 0xc0, 0, 0])
    );
}

#[test]
fn optimizer_merges_and_packs() {
    let item = |index, offset, length| ReadItem {
        area: 0x84,
        db: 1,
        offset,
        bit: 0,
        length,
        index,
    };
    let plan = optimizer::plan(
        5,
        462,
        480,
        20,
        &[item(0, 8, 2), item(1, 0, 4), item(2, 100, 4)],
    );
    assert_eq!(plan.len(), 1);
    let blocks = &plan[0];
    assert_eq!(blocks.len(), 2);
    assert_eq!((blocks[0].start, blocks[0].length), (0, 10));
    assert_eq!(
        blocks[0].items.iter().map(|i| i.index).collect::<Vec<_>>(),
        vec![1, 0]
    );
    assert_eq!(
        blocks[0].extract(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], &blocks[0].items[1]),
        &[8, 9]
    );
}
