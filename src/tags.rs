//! Tag addresses in the two dialects python-snap7's `snap7.tags` reads, a port of s7-lean's
//! `TagAddress` and `TagRender`:
//!
//! * PLC4X / STEP 7: `DB1.DBX0.0:BOOL`, `DB1:10:REAL[5]`, `M10.5:BOOL`, `MW20:WORD`;
//! * nodeS7 / pyS7: `DB1,X0.0`, `DB1,R4`, `DB1,S10.20`, `M10.5`, `IW22`.
//!
//! [`parse_tag`] follows python-snap7's `parse_tag` on ASCII text (other characters are
//! refused), [`Tag::to_plc4x`] is `str()` of a PLC4X tag and [`Tag::to_nodes7`] python-snap7's
//! `_render_nodes7`, which refuses the tags nodeS7 cannot name.

use std::fmt;

/// The memory area of a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagArea {
    DataBlock,
    Marker,
    Input,
    Output,
}

impl TagArea {
    /// python-snap7's area name: `DB`, `MK`, `PE` or `PA`.
    pub fn name(self) -> &'static str {
        match self {
            TagArea::DataBlock => "DB",
            TagArea::Marker => "MK",
            TagArea::Input => "PE",
            TagArea::Output => "PA",
        }
    }

    /// The S7 area code (0x84, 0x83, 0x81, 0x82).
    pub fn area(self) -> crate::Area {
        match self {
            TagArea::DataBlock => crate::Area::DataBlocks,
            TagArea::Marker => crate::Area::Markers,
            TagArea::Input => crate::Area::Inputs,
            TagArea::Output => crate::Area::Outputs,
        }
    }
}

/// Which syntax a tag was written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Plc4x,
    NodeS7,
}

/// A parsed tag: python-snap7's `Tag`. `datatype` is the upper-cased type text
/// (`STRING[020]` stays so); `count` is the number of array elements.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tag {
    pub area: TagArea,
    pub db: u32,
    pub offset: u32,
    pub bit: u32,
    pub datatype: String,
    pub count: u32,
}

/// Why a tag address was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagError(pub &'static str);

impl fmt::Display for TagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for TagError {}

type R<T> = Result<T, TagError>;

fn err<T>(msg: &'static str) -> R<T> {
    Err(TagError(msg))
}

// Characters

pub(crate) fn is_space(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\x1f'
    )
}

pub(crate) fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

fn is_upper(c: char) -> bool {
    c.is_ascii_uppercase()
}

pub(crate) fn upper(c: char) -> char {
    c.to_ascii_uppercase()
}

pub(crate) fn strip(s: &[char]) -> &[char] {
    let start = s.iter().position(|&c| !is_space(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&c| !is_space(c))
        .map_or(start, |i| i + 1);
    &s[start..end.max(start)]
}

pub(crate) fn split_on(c: char, s: &[char]) -> Vec<&[char]> {
    s.split(|&x| x == c).collect()
}

pub(crate) fn split_first(c: char, s: &[char]) -> Option<(&[char], &[char])> {
    let i = s.iter().position(|&x| x == c)?;
    Some((&s[..i], &s[i + 1..]))
}

fn take_while(s: &[char], f: impl Fn(char) -> bool) -> &[char] {
    &s[..s.iter().position(|&c| !f(c)).unwrap_or(s.len())]
}

fn drop_while(s: &[char], f: impl Fn(char) -> bool) -> &[char] {
    &s[s.iter().position(|&c| !f(c)).unwrap_or(s.len())..]
}

fn chars(s: &str) -> Vec<char> {
    s.chars().collect()
}

fn eq(a: &[char], b: &str) -> bool {
    a.iter().copied().eq(b.chars())
}

// Numbers

pub(crate) fn digits_value(s: &[char]) -> u128 {
    s.iter().fold(0u128, |n, &c| {
        n.wrapping_mul(10)
            .wrapping_add(u128::from(c as u32 - '0' as u32))
    })
}

fn parse_number(s: &[char]) -> R<u32> {
    if !all_digits(s) {
        return err("invalid number");
    }
    if drop_while(s, |c| c == '0').len() > 10 {
        return err("number out of range");
    }
    u32::try_from(digits_value(s)).or(Err(TagError("number out of range")))
}

// Datatypes

const STRING: &str = "STRING";
const WSTRING: &str = "WSTRING";
const FSTRING: &str = "FSTRING";
const BOOL: &str = "BOOL";
const TEXT_KINDS: [&str; 3] = [STRING, WSTRING, FSTRING];

const FIXED_SIZES: [(&str, u32); 26] = [
    ("BOOL", 1),
    ("BYTE", 1),
    ("SINT", 1),
    ("USINT", 1),
    ("CHAR", 1),
    ("INT", 2),
    ("UINT", 2),
    ("WORD", 2),
    ("WCHAR", 2),
    ("DATE", 2),
    ("S5TIME", 2),
    ("DINT", 4),
    ("UDINT", 4),
    ("DWORD", 4),
    ("REAL", 4),
    ("TIME", 4),
    ("TOD", 4),
    ("LINT", 8),
    ("ULINT", 8),
    ("LWORD", 8),
    ("LREAL", 8),
    ("LTIME", 8),
    ("LTOD", 8),
    ("LDT", 8),
    ("DT", 8),
    ("DTL", 12),
];

fn is_text_kind(s: &[char]) -> bool {
    TEXT_KINDS.iter().any(|k| eq(s, k))
}

/// `STRING[n]`, `WSTRING[n]` or `FSTRING[n]`: the kind and `n`.
pub(crate) fn text_type(datatype: &str) -> Option<(&'static str, u32)> {
    let d = chars(datatype);
    let (kind, rest) = split_first('[', &d)?;
    if !is_text_kind(kind) || rest.last() != Some(&']') {
        return None;
    }
    let n = parse_number(&rest[..rest.len() - 1]).ok()?;
    TEXT_KINDS.iter().find(|k| eq(kind, k)).map(|k| (*k, n))
}

impl Tag {
    /// The bytes the tag covers: BOOL arrays packed bit by bit from the tag's bit on;
    /// `None` for a type with no known size.
    pub fn size(&self) -> Option<u64> {
        let count = u64::from(self.count);
        match text_type(&self.datatype) {
            Some((kind, n)) => {
                let n = u64::from(n);
                Some(match kind {
                    FSTRING => n * count,
                    STRING => (2 + n) * count,
                    _ => (4 + 2 * n) * count,
                })
            }
            None if self.datatype == BOOL => Some((u64::from(self.bit) + count).div_ceil(8)),
            None => FIXED_SIZES
                .iter()
                .find(|(name, _)| *name == self.datatype)
                .map(|(_, size)| u64::from(*size) * count),
        }
    }

    fn type_part(&self) -> String {
        if text_type(&self.datatype).is_some() || self.count <= 1 {
            self.datatype.clone()
        } else {
            format!("{}[{}]", self.datatype, self.count)
        }
    }

    fn area_prefix(&self) -> &'static str {
        match self.area {
            TagArea::DataBlock => "DB",
            TagArea::Marker => "M",
            TagArea::Input => "I",
            TagArea::Output => "Q",
        }
    }

    /// The tag's PLC4X text, as `str()` of a python-snap7 PLC4X tag.
    pub fn to_plc4x(&self) -> String {
        let bool_type = self.datatype == BOOL;
        match (self.area, bool_type) {
            (TagArea::DataBlock, true) => {
                format!(
                    "DB{}.DBX{}.{}:{}",
                    self.db,
                    self.offset,
                    self.bit,
                    self.type_part()
                )
            }
            (TagArea::DataBlock, false) => {
                format!("DB{}:{}:{}", self.db, self.offset, self.type_part())
            }
            (_, true) => format!(
                "{}{}.{}:{}",
                self.area_prefix(),
                self.offset,
                self.bit,
                self.type_part()
            ),
            (_, false) => format!("{}{}:{}", self.area_prefix(), self.offset, self.type_part()),
        }
    }

    fn nodes7_nameable(&self) -> bool {
        if self.count != 1 || (self.area != TagArea::DataBlock && self.db != 0) {
            return false;
        }
        if self.datatype == BOOL {
            return self.bit <= 7;
        }
        self.bit == 0
            && (nodes7_code(&self.datatype).is_some()
                || match text_type(&self.datatype) {
                    Some((kind, n)) => {
                        (kind == STRING || kind == WSTRING)
                            && self.datatype == format!("{kind}[{n}]")
                    }
                    None => false,
                })
    }

    /// The tag's nodeS7 text, as python-snap7's `_render_nodes7` writes it, or `None` for a
    /// tag nodeS7 cannot name (an array, a type without a typecode, FSTRING).
    pub fn to_nodes7(&self) -> Option<String> {
        if !self.nodes7_nameable() {
            return None;
        }
        let body = if self.datatype == BOOL {
            format!(
                "{}{}.{}",
                if self.area == TagArea::DataBlock {
                    "X"
                } else {
                    ""
                },
                self.offset,
                self.bit
            )
        } else if let Some((kind, _)) = text_type(&self.datatype) {
            let length = self
                .datatype
                .split_once('[')
                .map_or("", |(_, rest)| &rest[..rest.len() - 1]);
            format!(
                "{}{}.{}",
                if kind == STRING { "S" } else { "WS" },
                self.offset,
                length
            )
        } else {
            format!(
                "{}{}",
                nodes7_code(&self.datatype).unwrap_or(&self.datatype),
                self.offset
            )
        };
        Some(match self.area {
            TagArea::DataBlock => format!("DB{},{body}", self.db),
            _ => format!("{}{body}", self.area_prefix()),
        })
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_plc4x())
    }
}

/// `_TYPE_TO_NODES7_CODE` without BOOL.
const NODES7_CODES: [(&str, &str); 13] = [
    ("BYTE", "B"),
    ("CHAR", "C"),
    ("SINT", "SINT"),
    ("USINT", "USINT"),
    ("INT", "I"),
    ("WORD", "W"),
    ("DINT", "DI"),
    ("DWORD", "DW"),
    ("REAL", "R"),
    ("LREAL", "LR"),
    ("LINT", "LI"),
    ("ULINT", "ULI"),
    ("LWORD", "LW"),
];

fn nodes7_code(datatype: &str) -> Option<&'static str> {
    NODES7_CODES
        .iter()
        .find(|(name, _)| *name == datatype)
        .map(|(_, code)| *code)
}

fn parse_type(type_part: &[char]) -> R<(String, u32)> {
    let t = strip(type_part);
    let whole = t.iter().collect::<String>();
    if t.contains(&'[')
        && t.last() == Some(&']')
        && let Some((base, rest)) = split_first('[', t)
    {
        let count = &rest[..rest.len() - 1];
        if !all_digits(count) {
            return err("invalid number");
        }
        if is_text_kind(base) {
            return Ok((whole, 1));
        }
        let n = parse_number(count)?;
        if n < 1 {
            return err("array count must be at least 1");
        }
        return Ok((base.iter().collect(), n));
    }
    Ok((whole, 1))
}

fn parse_offset(s: &[char]) -> R<(u32, u32)> {
    if s.contains(&'.') {
        match split_on('.', s).as_slice() {
            [b, bit] => Ok((parse_number(b)?, parse_number(bit)?)),
            _ => err("invalid offset"),
        }
    } else {
        Ok((parse_number(s)?, 0))
    }
}

fn parse_db_address(s: &[char]) -> R<(u32, u32)> {
    match s {
        ['D', 'B', 'X', rest @ ..] => parse_offset(rest),
        ['D', 'B', 'B' | 'W' | 'D', rest @ ..] => Ok((parse_number(rest)?, 0)),
        _ => err("invalid DB address"),
    }
}

fn parse_simple_address(s: &[char]) -> R<(u32, u32)> {
    match s {
        ['B' | 'W' | 'D', rest @ ..] => Ok((parse_number(rest)?, 0)),
        _ => parse_offset(s),
    }
}

fn check_bit(datatype: &str, part: &[char]) -> R<()> {
    if part.contains(&'.') && datatype != BOOL {
        err("only a BOOL tag takes a bit index")
    } else {
        Ok(())
    }
}

fn checked(t: Tag) -> R<Tag> {
    if t.datatype == BOOL && t.bit > 7 {
        err("bit index must be 0-7")
    } else {
        Ok(t)
    }
}

fn simple_area(c: char) -> Option<TagArea> {
    match c {
        'M' => Some(TagArea::Marker),
        'I' => Some(TagArea::Input),
        'Q' => Some(TagArea::Output),
        _ => None,
    }
}

fn parse_plc4x_upper(s: &[char]) -> R<Tag> {
    if !s.contains(&':') {
        return err("a PLC4X address needs a type");
    }
    match split_on(':', s).as_slice() {
        [['D', 'B', db @ ..], offset_part, type_part] => {
            let db = parse_number(db)?;
            let (offset, bit) = parse_offset(offset_part)?;
            let (datatype, count) = parse_type(type_part)?;
            check_bit(&datatype, offset_part)?;
            checked(Tag {
                area: TagArea::DataBlock,
                db,
                offset,
                bit,
                datatype,
                count,
            })
        }
        [addr, type_part] => {
            let (datatype, count) = parse_type(type_part)?;
            let addr: &[char] = match addr {
                ['%', rest @ ..] => rest,
                a => a,
            };
            match addr {
                ['D', 'B', db_addr @ ..] => {
                    if !db_addr.contains(&'.') {
                        return err("unsupported PLC4X address");
                    }
                    let (db_part, addr_part) =
                        split_first('.', addr).ok_or(TagError("unreachable"))?;
                    let db = parse_number(&db_part[2..])?;
                    let (offset, bit) = parse_db_address(addr_part)?;
                    check_bit(&datatype, addr_part)?;
                    checked(Tag {
                        area: TagArea::DataBlock,
                        db,
                        offset,
                        bit,
                        datatype,
                        count,
                    })
                }
                [c, rest @ ..] => match simple_area(*c) {
                    Some(area) => {
                        let (offset, bit) = parse_simple_address(rest)?;
                        check_bit(&datatype, addr)?;
                        checked(Tag {
                            area,
                            db: 0,
                            offset,
                            bit,
                            datatype,
                            count,
                        })
                    }
                    None => err("unsupported PLC4X address"),
                },
                [] => err("unsupported PLC4X address"),
            }
        }
        _ => err("invalid PLC4X address"),
    }
}

fn ascii(s: &[char]) -> R<()> {
    if s.iter().all(char::is_ascii) {
        Ok(())
    } else {
        err("not ASCII")
    }
}

fn upper_stripped(s: &[char]) -> Vec<char> {
    strip(s).iter().map(|&c| upper(c)).collect()
}

/// python-snap7's `PLC4XTag.parse`.
pub fn parse_plc4x(address: &str) -> Result<Tag, TagError> {
    let s = chars(address);
    ascii(&s)?;
    parse_plc4x_upper(&upper_stripped(&s))
}

const NODES7_TYPES: [(&str, &str); 17] = [
    ("USINT", "USINT"),
    ("SINT", "SINT"),
    ("ULI", "ULINT"),
    ("LI", "LINT"),
    ("LW", "LWORD"),
    ("LR", "LREAL"),
    ("WS", "WSTRING"),
    ("DI", "DINT"),
    ("DW", "DWORD"),
    ("X", "BOOL"),
    ("B", "BYTE"),
    ("C", "CHAR"),
    ("I", "INT"),
    ("W", "WORD"),
    ("D", "DWORD"),
    ("R", "REAL"),
    ("S", "STRING"),
];

fn nodes7_type(code: &[char], trailing: Option<&[char]>) -> R<(String, u32, u32)> {
    let Some((_, datatype)) = NODES7_TYPES.iter().find(|(c, _)| eq(code, c)) else {
        return err("unknown nodeS7 typecode");
    };
    if *datatype == BOOL {
        match trailing {
            Some(bit) => Ok((BOOL.to_string(), parse_number(bit)?, 1)),
            None => err("a nodeS7 BOOL needs a bit"),
        }
    } else if *datatype == STRING || *datatype == WSTRING {
        match trailing {
            Some(length) => Ok((format!("{datatype}[{}]", parse_number(length)?), 0, 1)),
            None => err("a nodeS7 string needs a length"),
        }
    } else {
        match trailing {
            Some(_) => err("this nodeS7 type takes no suffix"),
            None => Ok((datatype.to_string(), 0, 1)),
        }
    }
}

fn all_digits(s: &[char]) -> bool {
    !s.is_empty() && s.iter().all(|&c| is_digit(c))
}

fn offset_and_suffix(s: &[char]) -> Option<(&[char], Option<&[char]>)> {
    match split_on('.', s).as_slice() {
        [offset] if all_digits(offset) => Some((offset, None)),
        [offset, suffix] if all_digits(offset) && all_digits(suffix) => {
            Some((offset, Some(suffix)))
        }
        _ => None,
    }
}

fn nodes7_area(c: char) -> Option<TagArea> {
    match c {
        'M' => Some(TagArea::Marker),
        'I' | 'E' => Some(TagArea::Input),
        'Q' | 'A' => Some(TagArea::Output),
        _ => None,
    }
}

fn parse_nodes7_upper(s: &[char]) -> R<Tag> {
    let s: &[char] = match s {
        ['%', rest @ ..] => rest,
        a => a,
    };
    if let ['D', 'B', rest @ ..] = s
        && rest.contains(&',')
    {
        let (db, tail) = split_first(',', rest).ok_or(TagError("unreachable"))?;
        let code = take_while(tail, is_upper);
        if !all_digits(db) || code.is_empty() {
            return err("invalid nodeS7 DB address");
        }
        let Some((offset, trailing)) = offset_and_suffix(drop_while(tail, is_upper)) else {
            return err("invalid nodeS7 DB address");
        };
        let (datatype, bit, count) = nodes7_type(code, trailing)?;
        return checked(Tag {
            area: TagArea::DataBlock,
            db: parse_number(db)?,
            offset: parse_number(offset)?,
            bit,
            datatype,
            count,
        });
    }
    let [c, tail @ ..] = s else {
        return err("invalid nodeS7 address");
    };
    let (Some(area), Some((offset, trailing))) = (
        nodes7_area(*c),
        offset_and_suffix(drop_while(tail, is_upper)),
    ) else {
        return err("invalid nodeS7 address");
    };
    let code = take_while(tail, is_upper);
    let offset = parse_number(offset)?;
    if code.is_empty() {
        let Some(bit) = trailing else {
            return err("a bare nodeS7 address needs a bit");
        };
        return checked(Tag {
            area,
            db: 0,
            offset,
            bit: parse_number(bit)?,
            datatype: BOOL.to_string(),
            count: 1,
        });
    }
    let (datatype, bit, count) = nodes7_type(code, trailing)?;
    checked(Tag {
        area,
        db: 0,
        offset,
        bit,
        datatype,
        count,
    })
}

/// python-snap7's `NodeS7Tag.parse`.
pub fn parse_nodes7(address: &str) -> Result<Tag, TagError> {
    let s = chars(address);
    ascii(&s)?;
    parse_nodes7_upper(&upper_stripped(&s))
}

/// python-snap7's `parse_tag`: nodeS7 when the address has a comma, PLC4X when it has a
/// colon, and otherwise nodeS7, or an error in strict mode. In strict mode a type with no
/// known size is refused too.
pub fn parse_tag(address: &str, strict: bool) -> Result<(Dialect, Tag), TagError> {
    let s = chars(address);
    let t: String = strip(&s).iter().collect();
    let r = if t.contains(',') {
        (Dialect::NodeS7, parse_nodes7(&t)?)
    } else if t.contains(':') {
        (Dialect::Plc4x, parse_plc4x(&t)?)
    } else if strict {
        return err("ambiguous tag syntax");
    } else {
        (Dialect::NodeS7, parse_nodes7(&t)?)
    };
    if strict && r.1.size().is_none() {
        return err("type with no known size");
    }
    Ok(r)
}

impl std::str::FromStr for Tag {
    type Err = TagError;

    /// `parse_tag(text, strict=False)`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_tag(s, false).map(|(_, t)| t)
    }
}
