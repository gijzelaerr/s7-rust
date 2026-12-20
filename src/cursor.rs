//! A bounded, non-panicking reader over a byte slice.

use crate::error::DecodeError;

/// A cursor into immutable packet data. Every read is bounds-checked.
#[derive(Debug, Clone, Copy)]
pub struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Cursor { data, offset: 0 }
    }

    pub fn at(data: &'a [u8], offset: usize) -> Self {
        Cursor { data, offset }
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        if self.offset < self.data.len() {
            let value = self.data[self.offset];
            self.offset += 1;
            Ok(value)
        } else {
            Err(self.end(1))
        }
    }

    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u24(&mut self) -> Result<u32, DecodeError> {
        let b = self.bytes(3)?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }

    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    pub fn bytes(&mut self, count: usize) -> Result<&'a [u8], DecodeError> {
        if count <= self.remaining() {
            let start = self.offset;
            self.offset += count;
            Ok(&self.data[start..start + count])
        } else {
            Err(self.end(count))
        }
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let start = self.offset.min(self.data.len());
        self.offset = self.data.len().max(self.offset);
        &self.data[start..]
    }

    pub fn finish(&self) -> Result<(), DecodeError> {
        if self.offset == self.data.len() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes {
                offset: self.offset,
                count: self.remaining(),
            })
        }
    }

    fn end(&self, needed: usize) -> DecodeError {
        DecodeError::UnexpectedEnd {
            offset: self.offset,
            needed,
            available: self.remaining(),
        }
    }
}

/// Big-endian word at `offset`, or `None` past the end.
pub(crate) fn word_at(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *data.get(offset)?,
        *data.get(offset + 1)?,
    ]))
}
