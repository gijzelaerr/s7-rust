//! Typed DB access on [`Client`]: python-snap7's `db_read_*`/`db_write_*`, and the STRING and
//! WSTRING codecs they use (`get_string`/`set_string`, `get_wstring`/`set_wstring`).

use crate::client::Client;
use crate::error::{DecodeError, Error};

fn check_bit(bit: u8) -> Result<(), Error> {
    if bit > 7 {
        return Err(Error::InvalidArgument(format!(
            "bit index must be 0-7, got {bit}"
        )));
    }
    Ok(())
}

fn exactly<const N: usize>(data: &[u8]) -> Result<[u8; N], Error> {
    data.get(..N)
        .and_then(|d| d.try_into().ok())
        .ok_or(Error::Decode(DecodeError::UnexpectedEnd {
            offset: 0,
            needed: N,
            available: data.len(),
        }))
}

/// The bytes of a STRING\[`max_length`\] holding `value` (python-snap7's `set_string`): Latin-1
/// characters only, at most `max_length` (0-254) of them, padded with spaces.
pub fn encode_string(value: &str, max_length: usize) -> Result<Vec<u8>, Error> {
    if max_length > 254 {
        return Err(Error::InvalidArgument(format!(
            "STRING maximum length must be 0-254, got {max_length}"
        )));
    }
    let chars = value
        .chars()
        .map(|c| u8::try_from(u32::from(c)))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| Error::InvalidArgument("STRING takes Latin-1 characters only".into()))?;
    if chars.len() > max_length {
        return Err(Error::InvalidArgument(format!(
            "STRING value has {} characters, more than its maximum {max_length}",
            chars.len()
        )));
    }
    let mut data = vec![b' '; 2 + max_length];
    data[0] = max_length as u8;
    data[1] = chars.len() as u8;
    data[2..2 + chars.len()].copy_from_slice(&chars);
    Ok(data)
}

/// The text of a STRING (python-snap7's `get_string`): maximum and current length, then Latin-1
/// characters.
pub fn decode_string(data: &[u8]) -> Result<String, DecodeError> {
    let [max, len] = *data.first_chunk::<2>().ok_or(DecodeError::UnexpectedEnd {
        offset: 0,
        needed: 2,
        available: data.len(),
    })?;
    if len > max || max > 254 {
        return Err(DecodeError::field(
            1,
            format!("STRING holds {len} characters, its maximum is {max} (at most 254)"),
        ));
    }
    let chars = data
        .get(2..2 + usize::from(len))
        .ok_or(DecodeError::UnexpectedEnd {
            offset: 2,
            needed: usize::from(len),
            available: data.len() - 2,
        })?;
    Ok(chars.iter().map(|&b| char::from(b)).collect())
}

/// The bytes of a WSTRING\[`max_length`\] holding `value` (python-snap7's `set_wstring`):
/// characters of the Basic Multilingual Plane only, at most `max_length` (0-16382) of them;
/// the unused buffer is zero.
pub fn encode_wstring(value: &str, max_length: usize) -> Result<Vec<u8>, Error> {
    if max_length > 16382 {
        return Err(Error::InvalidArgument(format!(
            "WSTRING maximum length must be 0-16382, got {max_length}"
        )));
    }
    let units = value
        .chars()
        .map(|c| u16::try_from(u32::from(c)))
        .collect::<Result<Vec<u16>, _>>()
        .map_err(|_| {
            Error::InvalidArgument(
                "WSTRING takes characters of the Basic Multilingual Plane only".into(),
            )
        })?;
    if units.len() > max_length {
        return Err(Error::InvalidArgument(format!(
            "WSTRING value has {} characters, more than its maximum {max_length}",
            units.len()
        )));
    }
    let mut data = vec![0; 4 + 2 * max_length];
    data[..2].copy_from_slice(&(max_length as u16).to_be_bytes());
    data[2..4].copy_from_slice(&(units.len() as u16).to_be_bytes());
    for (i, u) in units.iter().enumerate() {
        data[4 + 2 * i..6 + 2 * i].copy_from_slice(&u.to_be_bytes());
    }
    Ok(data)
}

/// The text of a WSTRING (python-snap7's `get_wstring`): maximum and current length as 16-bit
/// words, then UTF-16BE characters.
pub fn decode_wstring(data: &[u8]) -> Result<String, DecodeError> {
    let header = data.first_chunk::<4>().ok_or(DecodeError::UnexpectedEnd {
        offset: 0,
        needed: 4,
        available: data.len(),
    })?;
    let max = u16::from_be_bytes([header[0], header[1]]);
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if len > usize::from(max) || max > 16382 {
        return Err(DecodeError::field(
            2,
            format!("WSTRING holds {len} characters, its maximum is {max} (at most 16382)"),
        ));
    }
    let bytes = data.get(4..4 + 2 * len).ok_or(DecodeError::UnexpectedEnd {
        offset: 4,
        needed: 2 * len,
        available: data.len() - 4,
    })?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|u| u16::from_be_bytes(*u))
        .collect();
    String::from_utf16(&units).map_err(|_| DecodeError::field(4, "WSTRING is not valid UTF-16"))
}

impl Client {
    /// Bit `bit_offset` of byte `byte_offset` of a data block.
    pub fn db_read_bool(
        &mut self,
        db_number: u16,
        byte_offset: usize,
        bit_offset: u8,
    ) -> Result<bool, Error> {
        check_bit(bit_offset)?;
        let [b] = exactly::<1>(&self.db_read(db_number, byte_offset, 1)?)?;
        Ok(b >> bit_offset & 1 == 1)
    }

    /// Set or clear one bit: reads the byte, changes the bit and writes the byte back.
    pub fn db_write_bool(
        &mut self,
        db_number: u16,
        byte_offset: usize,
        bit_offset: u8,
        value: bool,
    ) -> Result<(), Error> {
        check_bit(bit_offset)?;
        let [mut b] = exactly::<1>(&self.db_read(db_number, byte_offset, 1)?)?;
        if value {
            b |= 1 << bit_offset;
        } else {
            b &= !(1 << bit_offset);
        }
        self.db_write(db_number, byte_offset, &[b])
    }

    /// A BYTE (or USINT).
    pub fn db_read_byte(&mut self, db_number: u16, offset: usize) -> Result<u8, Error> {
        Ok(exactly::<1>(&self.db_read(db_number, offset, 1)?)?[0])
    }

    /// Write a BYTE (or USINT).
    pub fn db_write_byte(&mut self, db_number: u16, offset: usize, value: u8) -> Result<(), Error> {
        self.db_write(db_number, offset, &[value])
    }

    /// An INT (16-bit signed).
    pub fn db_read_int(&mut self, db_number: u16, offset: usize) -> Result<i16, Error> {
        Ok(i16::from_be_bytes(exactly(
            &self.db_read(db_number, offset, 2)?,
        )?))
    }

    /// Write an INT (16-bit signed).
    pub fn db_write_int(&mut self, db_number: u16, offset: usize, value: i16) -> Result<(), Error> {
        self.db_write(db_number, offset, &value.to_be_bytes())
    }

    /// A UINT (16-bit unsigned).
    pub fn db_read_uint(&mut self, db_number: u16, offset: usize) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(exactly(
            &self.db_read(db_number, offset, 2)?,
        )?))
    }

    /// Write a UINT (16-bit unsigned).
    pub fn db_write_uint(
        &mut self,
        db_number: u16,
        offset: usize,
        value: u16,
    ) -> Result<(), Error> {
        self.db_write(db_number, offset, &value.to_be_bytes())
    }

    /// A WORD, as [`Client::db_read_uint`].
    pub fn db_read_word(&mut self, db_number: u16, offset: usize) -> Result<u16, Error> {
        self.db_read_uint(db_number, offset)
    }

    /// Write a WORD, as [`Client::db_write_uint`].
    pub fn db_write_word(
        &mut self,
        db_number: u16,
        offset: usize,
        value: u16,
    ) -> Result<(), Error> {
        self.db_write_uint(db_number, offset, value)
    }

    /// A DINT (32-bit signed).
    pub fn db_read_dint(&mut self, db_number: u16, offset: usize) -> Result<i32, Error> {
        Ok(i32::from_be_bytes(exactly(
            &self.db_read(db_number, offset, 4)?,
        )?))
    }

    /// Write a DINT (32-bit signed).
    pub fn db_write_dint(
        &mut self,
        db_number: u16,
        offset: usize,
        value: i32,
    ) -> Result<(), Error> {
        self.db_write(db_number, offset, &value.to_be_bytes())
    }

    /// A UDINT (32-bit unsigned).
    pub fn db_read_udint(&mut self, db_number: u16, offset: usize) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(exactly(
            &self.db_read(db_number, offset, 4)?,
        )?))
    }

    /// Write a UDINT (32-bit unsigned).
    pub fn db_write_udint(
        &mut self,
        db_number: u16,
        offset: usize,
        value: u32,
    ) -> Result<(), Error> {
        self.db_write(db_number, offset, &value.to_be_bytes())
    }

    /// A DWORD, as [`Client::db_read_udint`].
    pub fn db_read_dword(&mut self, db_number: u16, offset: usize) -> Result<u32, Error> {
        self.db_read_udint(db_number, offset)
    }

    /// Write a DWORD, as [`Client::db_write_udint`].
    pub fn db_write_dword(
        &mut self,
        db_number: u16,
        offset: usize,
        value: u32,
    ) -> Result<(), Error> {
        self.db_write_udint(db_number, offset, value)
    }

    /// A REAL (IEEE 754 single precision).
    pub fn db_read_real(&mut self, db_number: u16, offset: usize) -> Result<f32, Error> {
        Ok(f32::from_be_bytes(exactly(
            &self.db_read(db_number, offset, 4)?,
        )?))
    }

    /// Write a REAL (IEEE 754 single precision).
    pub fn db_write_real(
        &mut self,
        db_number: u16,
        offset: usize,
        value: f32,
    ) -> Result<(), Error> {
        self.db_write(db_number, offset, &value.to_be_bytes())
    }

    /// An LREAL (IEEE 754 double precision).
    pub fn db_read_lreal(&mut self, db_number: u16, offset: usize) -> Result<f64, Error> {
        Ok(f64::from_be_bytes(exactly(
            &self.db_read(db_number, offset, 8)?,
        )?))
    }

    /// Write an LREAL (IEEE 754 double precision).
    pub fn db_write_lreal(
        &mut self,
        db_number: u16,
        offset: usize,
        value: f64,
    ) -> Result<(), Error> {
        self.db_write(db_number, offset, &value.to_be_bytes())
    }

    /// A STRING: reads its 2-byte header, then the characters it holds.
    pub fn db_read_string(&mut self, db_number: u16, offset: usize) -> Result<String, Error> {
        let [max, _] = exactly::<2>(&self.db_read(db_number, offset, 2)?)?;
        let data = self.db_read(db_number, offset, 2 + usize::from(max))?;
        Ok(decode_string(&data)?)
    }

    /// Write a STRING\[`max_length`\] (python-snap7's default is 254), padded with spaces.
    pub fn db_write_string(
        &mut self,
        db_number: u16,
        offset: usize,
        value: &str,
        max_length: usize,
    ) -> Result<(), Error> {
        let data = encode_string(value, max_length)?;
        self.db_write(db_number, offset, &data)
    }

    /// A WSTRING: reads its 4-byte header, then its whole buffer.
    pub fn db_read_wstring(&mut self, db_number: u16, offset: usize) -> Result<String, Error> {
        let header = exactly::<4>(&self.db_read(db_number, offset, 4)?)?;
        let max = usize::from(u16::from_be_bytes([header[0], header[1]]));
        let data = self.db_read(db_number, offset, 4 + 2 * max)?;
        Ok(decode_wstring(&data)?)
    }

    /// Write a WSTRING\[`max_length`\] (python-snap7's default is 254).
    pub fn db_write_wstring(
        &mut self,
        db_number: u16,
        offset: usize,
        value: &str,
        max_length: usize,
    ) -> Result<(), Error> {
        let data = encode_wstring(value, max_length)?;
        self.db_write(db_number, offset, &data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings() {
        let d = encode_string("Grüß", 6).unwrap();
        assert_eq!(d, [6, 4, b'G', b'r', 0xFC, 0xDF, b' ', b' ']);
        assert_eq!(decode_string(&d).unwrap(), "Grüß");
        assert!(encode_string("€", 4).is_err());
        assert!(encode_string("abcde", 4).is_err());
        assert!(encode_string("", 255).is_err());
        for bad in [
            &[4][..],
            &[4, 5, b'a', b'b', b'c', b'd', b'e'],
            &[255, 1, b'a'],
            &[4, 3, b'a'],
        ] {
            assert!(decode_string(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn wstrings() {
        let d = encode_wstring("aΩ", 3).unwrap();
        assert_eq!(d, [0, 3, 0, 2, 0, b'a', 0x03, 0xA9, 0, 0]);
        assert_eq!(decode_wstring(&d).unwrap(), "aΩ");
        assert!(encode_wstring("😀", 4).is_err());
        assert!(encode_wstring("abc", 2).is_err());
        assert!(encode_wstring("", 16383).is_err());
        for bad in [
            &[0, 1, 0][..],
            &[0, 1, 0, 2, 0, b'a', 0, b'b'],
            &[0x40, 0, 0, 0],
            &[0, 2, 0, 2, 0, b'a'],
            &[0, 1, 0, 1, 0xD8, 0x00],
        ] {
            assert!(decode_wstring(bad).is_err(), "{bad:?}");
        }
    }
}
