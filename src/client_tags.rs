//! Typed tag access on [`Client`]: python-snap7's `read_tag`, `write_tag` and `read_tags`.

use crate::client::{Client, ReadItem};
use crate::error::Error;
use crate::optimizer;
use crate::tags::{Tag, TagError};
use crate::tagvalue::{Value, decode_tag, encode_tag};

/// The largest gap, in bytes, [`Client::read_tags`] reads over to merge two tags into one
/// range (python-snap7's `multi_read_max_gap`).
pub const MULTI_READ_MAX_GAP: u64 = 5;

fn resolve(tag: &str) -> Result<Tag, Error> {
    tag.parse::<Tag>().map_err(tag_error)
}

fn tag_error(e: TagError) -> Error {
    Error::InvalidArgument(format!("tag: {e}"))
}

fn size_of(tag: &Tag) -> Result<usize, Error> {
    tag.size()
        .and_then(|s| usize::try_from(s).ok())
        .ok_or_else(|| Error::InvalidArgument(format!("tag {tag}: type with no known size")))
}

fn db_of(tag: &Tag) -> Result<u16, Error> {
    u16::try_from(tag.db).map_err(|_| Error::InvalidArgument(format!("tag {tag}: DB number")))
}

fn decoded(tag: &Tag, data: &[u8]) -> Result<Vec<Value>, Error> {
    decode_tag(tag, data).ok_or_else(|| {
        Error::Decode(crate::DecodeError::field(
            0,
            "tag bytes do not hold a value of the tag's type",
        ))
    })
}

impl Client {
    /// Read a tag given as text (`DB1.DBX0.0:BOOL`, `DB1:10:REAL[5]`, `DB1,I4`, `MW20:WORD`):
    /// one value per array element.
    pub fn read_tag(&mut self, tag: &str) -> Result<Vec<Value>, Error> {
        self.read_tag_parsed(&resolve(tag)?)
    }

    /// [`Client::read_tag`] for a parsed tag.
    pub fn read_tag_parsed(&mut self, tag: &Tag) -> Result<Vec<Value>, Error> {
        let size = size_of(tag)?;
        let data = self.read_area(tag.area.area(), db_of(tag)?, tag.offset as usize, size)?;
        decoded(tag, &data)
    }

    /// Write a tag's values (one per array element). A BOOL tag reads its bytes first and
    /// keeps the bits around the ones written, as python-snap7 does.
    pub fn write_tag(&mut self, tag: &str, values: &[Value]) -> Result<(), Error> {
        self.write_tag_parsed(&resolve(tag)?, values)
    }

    /// [`Client::write_tag`] for a parsed tag.
    pub fn write_tag_parsed(&mut self, tag: &Tag, values: &[Value]) -> Result<(), Error> {
        let size = size_of(tag)?;
        let db = db_of(tag)?;
        let current = if tag.datatype == "BOOL" {
            self.read_area(tag.area.area(), db, tag.offset as usize, size)?
        } else {
            vec![0; size]
        };
        let data = encode_tag(tag, &current, values).ok_or_else(|| {
            Error::InvalidArgument(format!("tag {tag}: values do not fit the tag's type"))
        })?;
        self.write_area(tag.area.area(), db, tag.offset as usize, &data)
    }

    /// Read several tags in as few requests as possible: the tags are merged into ranges and
    /// packed into PDUs by python-snap7's read optimizer ([`crate::optimizer`]).
    pub fn read_tags(&mut self, tags: &[&str]) -> Result<Vec<Vec<Value>>, Error> {
        let parsed = tags
            .iter()
            .map(|t| resolve(t))
            .collect::<Result<Vec<Tag>, Error>>()?;
        self.read_tags_parsed(&parsed)
    }

    /// [`Client::read_tags`] for parsed tags.
    pub fn read_tags_parsed(&mut self, tags: &[Tag]) -> Result<Vec<Vec<Value>>, Error> {
        let mut items = Vec::with_capacity(tags.len());
        for (index, t) in tags.iter().enumerate() {
            items.push(optimizer::ReadItem {
                area: t.area.area().code(),
                db: db_of(t)?,
                offset: u64::from(t.offset),
                bit: 0,
                length: size_of(t)? as u64,
                index,
            });
        }
        let pdu = self.pdu_length() as u64;
        let plan = optimizer::plan(
            MULTI_READ_MAX_GAP,
            pdu.saturating_sub(18).max(1),
            pdu,
            crate::s7::MAX_ITEM_COUNT,
            &items,
        );
        let mut data: Vec<Vec<u8>> = vec![Vec::new(); tags.len()];
        for packet in plan {
            let reads: Vec<ReadItem> = packet
                .iter()
                .map(|b| ReadItem {
                    area: tags[b.items[0].index].area.area(),
                    db_number: b.db,
                    start: b.start as usize,
                    count: b.length as usize,
                })
                .collect();
            let replies = self.read_multi_vars(&reads)?;
            for (block, reply) in packet.iter().zip(replies) {
                let buffer = reply?;
                for item in &block.items {
                    data[item.index] = block.extract(&buffer, item).to_vec();
                }
            }
        }
        tags.iter().zip(&data).map(|(t, d)| decoded(t, d)).collect()
    }
}
