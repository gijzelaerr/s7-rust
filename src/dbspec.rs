//! python-snap7's DB specification text (`snap7.util.db.parse_specification`), a port of
//! s7-lean's `DbSpec`: one member a line, the byte index, the name and the type,
//!
//! ```text
//! 0.0    running     BOOL
//! 2      speed       INT
//! 4.0    name        STRING[20]
//! ```
//!
//! Empty lines and lines starting with `#` are skipped; a later line with the same name
//! replaces the earlier one in place, as a Python `dict` does.

use crate::tags::{digits_value, is_space, split_on, strip, upper};

/// One member of a specification: `parse_specification`'s key and `(index, type)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub index: String,
    pub datatype: String,
}

impl Entry {
    /// Where `Row.get_value` reads the member: the byte and, for a BOOL, the bit. `None`
    /// when the member is a BOOL whose index has no bit, or a bit above 255.
    pub fn offset(&self) -> Option<(u64, Option<u8>)> {
        let index: Vec<char> = self.index.chars().collect();
        if self.datatype.chars().map(upper).eq("BOOL".chars()) {
            match split_on('.', &index).as_slice() {
                [a, b] => Some((
                    digits_value(a) as u64,
                    Some(digits_value(b).try_into().ok()?),
                )),
                _ => None,
            }
        } else {
            let int_part = &index[..index
                .iter()
                .position(|c| !c.is_ascii_digit())
                .unwrap_or(index.len())];
            Some((digits_value(int_part) as u64, None))
        }
    }
}

fn split_index(s: &[char]) -> Option<(&[char], &[char])> {
    let digits = |s: &[char]| {
        s.iter()
            .position(|c| !c.is_ascii_digit())
            .unwrap_or(s.len())
    };
    let a = digits(s);
    if a == 0 {
        return None;
    }
    match s[a..] {
        ['.', ..] => {
            let b = digits(&s[a + 1..]);
            if b == 0 {
                None
            } else {
                Some((&s[..a + 1 + b], &s[a + 1 + b..]))
            }
        }
        _ => Some((&s[..a], &s[a..])),
    }
}

fn split_name_type(r: &[char]) -> Option<(&[char], &[char])> {
    let cut = r.iter().rposition(|&c| is_space(c)).map_or(0, |i| i + 1);
    let (before, datatype) = r.split_at(cut);
    if datatype.is_empty() {
        None
    } else if before.iter().all(|&c| is_space(c)) {
        (before.len() >= 2).then_some((&before[..0], datatype))
    } else {
        Some((strip(before), datatype))
    }
}

fn parse_line(line: &[char]) -> Option<Entry> {
    if line.is_empty() || line.iter().find(|&&c| !is_space(c)) == Some(&'#') {
        return None;
    }
    let (index, r) = split_index(strip(line))?;
    if !r.first().is_some_and(|&c| is_space(c)) {
        return None;
    }
    let (name, datatype) = split_name_type(r)?;
    Some(Entry {
        name: name.iter().collect(),
        index: index.iter().collect(),
        datatype: datatype.iter().collect(),
    })
}

/// `parse_specification`: the members in the order a Python `dict` keeps them.
pub fn parse_specification(text: &str) -> Vec<Entry> {
    let chars: Vec<char> = text.chars().collect();
    let mut entries: Vec<Entry> = Vec::new();
    for line in split_on('\n', &chars) {
        if let Some(e) = parse_line(line) {
            match entries.iter_mut().find(|x| x.name == e.name) {
                Some(x) => *x = e,
                None => entries.push(e),
            }
        }
    }
    entries
}
