//! The values in a tag's bytes, as python-snap7's `decode_tag` and `encode_tag` read and write
//! them (`read_tag`, `write_tag`); a port of s7-lean's `TagValue`.
//!
//! * a BOOL tag of `count` elements is `count` bits from the tag's bit on, packed as a data
//!   block packs Array of Bool; writing it keeps every other bit of those bytes;
//! * any other fixed-size type is `count` elements of its width, one after the other;
//! * `STRING[n]`, `FSTRING[n]` and `WSTRING[n]` as `get_string`, `get_fstring` and
//!   `get_wstring` read them (latin-1 bytes; UTF-16 code units for WSTRING).
//!
//! Values are plain numbers: REAL and LREAL are their IEEE 754 bits (see [`Value::real`]),
//! the date and time types the numbers of [`crate::datetime`]. Where python-snap7 rounds or
//! wraps a value the type cannot hold, [`encode_tag`] refuses it.

use crate::datetime::{
    DATE_MAX_DAYS, Dt, Dtl, LDT_MAX_NS, LTOD_MAX_NS, TOD_MAX_MS, decode_dt, decode_dtl,
    decode_s5time, encode_dt, encode_dtl, encode_s5time,
};
use crate::tags::{Tag, text_type};

/// One element of a tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Bool(bool),
    /// An unsigned number; REAL and LREAL as their IEEE 754 bits.
    Nat(u64),
    Int(i64),
    Dt(Dt),
    Dtl(Dtl),
    /// The bytes of a STRING or FSTRING (latin-1: one byte per character).
    Chars(Vec<u8>),
    /// The UTF-16 code units of a WSTRING.
    WChars(Vec<u16>),
}

impl Value {
    /// A REAL value.
    pub fn real(v: f32) -> Value {
        Value::Nat(u64::from(v.to_bits()))
    }

    /// An LREAL value.
    pub fn lreal(v: f64) -> Value {
        Value::Nat(v.to_bits())
    }

    /// A STRING or FSTRING value from text, `None` when a character is not latin-1.
    pub fn latin1(text: &str) -> Option<Value> {
        text.chars()
            .map(|c| u8::try_from(u32::from(c)).ok())
            .collect::<Option<Vec<u8>>>()
            .map(Value::Chars)
    }

    /// A WSTRING value from text.
    pub fn wide(text: &str) -> Value {
        Value::WChars(text.encode_utf16().collect())
    }

    /// The value as text: BOOL `0`/`1`, numbers as numbers, DT and DTL as their fields
    /// joined by `:`, strings as the hex of their bytes (`-` for empty).
    pub fn text(&self) -> String {
        let hex_or_dash = |s: String| if s.is_empty() { "-".to_string() } else { s };
        match self {
            Value::Bool(b) => if *b { "1" } else { "0" }.to_string(),
            Value::Nat(n) => n.to_string(),
            Value::Int(i) => i.to_string(),
            Value::Dt(v) => [
                v.year,
                v.month,
                v.day,
                v.hour,
                v.minute,
                v.second,
                v.millisecond,
                v.weekday,
            ]
            .map(|x| x.to_string())
            .join(":"),
            Value::Dtl(v) => [
                v.year,
                v.month,
                v.day,
                v.weekday,
                v.hour,
                v.minute,
                v.second,
                v.nanosecond,
            ]
            .map(|x| x.to_string())
            .join(":"),
            Value::Chars(c) => hex_or_dash(crate::hex::encode(c)),
            Value::WChars(u) => hex_or_dash(u.iter().map(|w| format!("{w:04x}")).collect()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Codec {
    Nat(usize, fn(u64) -> bool),
    Int(usize),
    Dt,
    Dtl,
    S5,
    Str(u32),
    FStr(u32),
    WStr(u32),
}

fn any(_: u64) -> bool {
    true
}

fn not_surrogate(u: u64) -> bool {
    !(0xd800..=0xdfff).contains(&u)
}

fn be_val(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

fn be_n(k: usize, n: u64) -> Vec<u8> {
    n.to_be_bytes()[8 - k..].to_vec()
}

const CODECS: [(&str, Codec); 25] = [
    ("BYTE", Codec::Nat(1, any)),
    ("SINT", Codec::Int(1)),
    ("USINT", Codec::Nat(1, any)),
    ("CHAR", Codec::Nat(1, any)),
    ("INT", Codec::Int(2)),
    ("UINT", Codec::Nat(2, any)),
    ("WORD", Codec::Nat(2, any)),
    ("WCHAR", Codec::Nat(2, not_surrogate)),
    ("DATE", Codec::Nat(2, |d| d <= DATE_MAX_DAYS as u64)),
    ("S5TIME", Codec::S5),
    ("DINT", Codec::Int(4)),
    ("UDINT", Codec::Nat(4, any)),
    ("DWORD", Codec::Nat(4, any)),
    ("REAL", Codec::Nat(4, any)),
    ("TIME", Codec::Int(4)),
    ("TOD", Codec::Nat(4, |t| t <= TOD_MAX_MS as u64)),
    ("LINT", Codec::Int(8)),
    ("ULINT", Codec::Nat(8, any)),
    ("LWORD", Codec::Nat(8, any)),
    ("LREAL", Codec::Nat(8, any)),
    ("LTIME", Codec::Int(8)),
    ("LTOD", Codec::Nat(8, |t| t <= LTOD_MAX_NS)),
    ("LDT", Codec::Nat(8, |t| t <= LDT_MAX_NS)),
    ("DT", Codec::Dt),
    ("DTL", Codec::Dtl),
];

fn units(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes(*p))
        .collect()
}

impl Codec {
    fn width(self) -> usize {
        match self {
            Codec::Nat(k, _) | Codec::Int(k) => k,
            Codec::Dt => 8,
            Codec::Dtl => 12,
            Codec::S5 => 2,
            Codec::Str(n) => 2 + n as usize,
            Codec::FStr(n) => n as usize,
            Codec::WStr(n) => 4 + 2 * n as usize,
        }
    }

    fn decode(self, b: &[u8]) -> Option<Value> {
        match self {
            Codec::Nat(k, ok) => (b.len() == k && ok(be_val(b))).then(|| Value::Nat(be_val(b))),
            Codec::Int(k) => {
                if b.len() != k {
                    return None;
                }
                let u = be_val(b);
                let shift = 64 - 8 * k as u32;
                Some(Value::Int(((u << shift) as i64) >> shift))
            }
            Codec::Dt => decode_dt(b).map(Value::Dt),
            Codec::Dtl => decode_dtl(b).map(Value::Dtl),
            Codec::S5 => decode_s5time(b).map(|v| Value::Nat(u64::from(v))),
            Codec::Str(n) => {
                let [m, l, rest @ ..] = b else { return None };
                let (m, l) = (u32::from(*m), u32::from(*l));
                (rest.len() == n as usize && n <= 254 && l <= m && m <= 254 && l <= n)
                    .then(|| Value::Chars(rest[..l as usize].to_vec()))
            }
            Codec::FStr(n) => (b.len() == n as usize).then(|| {
                let end = b.iter().rposition(|&c| c != 0x20).map_or(0, |i| i + 1);
                Value::Chars(b[..end].to_vec())
            }),
            Codec::WStr(n) => {
                let [m1, m2, l1, l2, rest @ ..] = b else {
                    return None;
                };
                let m = u32::from(u16::from_be_bytes([*m1, *m2]));
                let l = u32::from(u16::from_be_bytes([*l1, *l2]));
                if !(rest.len() == 2 * n as usize && n <= 16382 && l <= m && m <= 16382 && l <= n) {
                    return None;
                }
                let us = units(&rest[..2 * l as usize]);
                us.iter()
                    .all(|&u| not_surrogate(u64::from(u)))
                    .then_some(Value::WChars(us))
            }
        }
    }

    fn encode(self, v: &Value) -> Option<Vec<u8>> {
        match (self, v) {
            (Codec::Nat(k, ok), Value::Nat(n)) => {
                ((k == 8 || *n < 1u64 << (8 * k)) && ok(*n)).then(|| be_n(k, *n))
            }
            (Codec::Int(k), Value::Int(v)) => {
                let bits = 8 * k as u32;
                let fits = k == 8 || (-(1i64 << (bits - 1))..(1i64 << (bits - 1))).contains(v);
                fits.then(|| be_n(k, *v as u64))
            }
            (Codec::Dt, Value::Dt(v)) => v.is_valid().then(|| encode_dt(v).to_vec()),
            (Codec::Dtl, Value::Dtl(v)) => v.is_valid().then(|| encode_dtl(v).to_vec()),
            (Codec::S5, Value::Nat(ms)) => {
                let ms32 = u32::try_from(*ms).ok()?;
                let b = encode_s5time(ms32);
                (decode_s5time(&b) == Some(ms32)).then(|| b.to_vec())
            }
            (Codec::Str(n), Value::Chars(c)) => (c.len() <= n as usize && n <= 254).then(|| {
                let mut out = vec![n as u8, c.len() as u8];
                out.extend_from_slice(c);
                out.resize(2 + n as usize, 0x20);
                out
            }),
            (Codec::FStr(n), Value::Chars(c)) => (c.len() <= n as usize && c.last() != Some(&0x20))
                .then(|| {
                    let mut out = c.clone();
                    out.resize(n as usize, 0x20);
                    out
                }),
            (Codec::WStr(n), Value::WChars(us)) => {
                let ok = us.len() <= n as usize
                    && n <= 16382
                    && us.iter().all(|&u| not_surrogate(u64::from(u)));
                ok.then(|| {
                    let mut out = (n as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&(us.len() as u16).to_be_bytes());
                    for u in us {
                        out.extend_from_slice(&u.to_be_bytes());
                    }
                    out.resize(4 + 2 * n as usize, 0);
                    out
                })
            }
            _ => None,
        }
    }
}

enum Layout {
    Bits,
    Elems(Codec),
}

fn layout(datatype: &str) -> Option<Layout> {
    if datatype == "BOOL" {
        return Some(Layout::Bits);
    }
    if let Some((kind, n)) = text_type(datatype) {
        return Some(Layout::Elems(match kind {
            "FSTRING" => Codec::FStr(n),
            "STRING" => Codec::Str(n),
            _ => Codec::WStr(n),
        }));
    }
    CODECS
        .iter()
        .find(|(name, _)| *name == datatype)
        .map(|(_, c)| Layout::Elems(*c))
}

fn bit_bytes(bit: u32, count: u32) -> usize {
    (u64::from(bit) + u64::from(count)).div_ceil(8) as usize
}

fn bit_of(bytes: &[u8], i: usize) -> bool {
    bytes[i / 8] >> (i % 8) & 1 == 1
}

/// `decode_tag`: the tag's elements in `bytes`, which must be exactly the tag's size.
pub fn decode_tag(tag: &Tag, bytes: &[u8]) -> Option<Vec<Value>> {
    match layout(&tag.datatype)? {
        Layout::Bits => {
            if bytes.len() != bit_bytes(tag.bit, tag.count) {
                return None;
            }
            let start = tag.bit as usize;
            Some(
                (start..start + tag.count as usize)
                    .map(|i| Value::Bool(bit_of(bytes, i)))
                    .collect(),
            )
        }
        Layout::Elems(c) => {
            let w = c.width();
            if bytes.len() as u64 != w as u64 * u64::from(tag.count) {
                return None;
            }
            (0..tag.count as usize)
                .map(|i| c.decode(&bytes[i * w..(i + 1) * w]))
                .collect()
        }
    }
}

/// `encode_tag`: the bytes to write for `values`. `current` is what the tag's bytes hold
/// now; only a BOOL tag keeps anything of it (the bits around the written ones).
pub fn encode_tag(tag: &Tag, current: &[u8], values: &[Value]) -> Option<Vec<u8>> {
    match layout(&tag.datatype)? {
        Layout::Bits => {
            let bools = values
                .iter()
                .map(|v| match v {
                    Value::Bool(b) => Some(*b),
                    _ => None,
                })
                .collect::<Option<Vec<bool>>>()?;
            if current.len() != bit_bytes(tag.bit, tag.count) || bools.len() != tag.count as usize {
                return None;
            }
            let mut out = current.to_vec();
            for (j, b) in bools.into_iter().enumerate() {
                let i = tag.bit as usize + j;
                if b {
                    out[i / 8] |= 1 << (i % 8);
                } else {
                    out[i / 8] &= !(1 << (i % 8));
                }
            }
            Some(out)
        }
        Layout::Elems(c) => {
            if values.len() != tag.count as usize {
                return None;
            }
            let mut out = Vec::new();
            for v in values {
                out.extend(c.encode(v)?);
            }
            Some(out)
        }
    }
}
