//! Date, time and character values as python-snap7's `snap7.util` getters and setters read and
//! write them: DATE, TIME_OF_DAY, LTIME_OF_DAY, TIME, LTIME, S5TIME, DATE_AND_TIME, DTL, LDT,
//! CHAR and WCHAR. Values are plain numbers and fields; ranges follow TIA Portal where it is
//! stricter than python-snap7.

fn be_val(bytes: &[u8]) -> u128 {
    bytes
        .iter()
        .fold(0u128, |acc, &b| acc * 256 + u128::from(b))
}

fn be_n(k: usize, value: u128) -> Vec<u8> {
    let mut out = vec![0u8; k];
    let mut v = value;
    for byte in out.iter_mut().rev() {
        *byte = (v % 256) as u8;
        v /= 256;
    }
    out
}

fn bcd(n: u32) -> u8 {
    (n / 10 * 16 + n % 10) as u8
}

fn unbcd(b: u8) -> Option<u32> {
    if b / 16 <= 9 && b % 16 <= 9 {
        Some(u32::from(b / 16) * 10 + u32::from(b % 16))
    } else {
        None
    }
}

pub(crate) fn is_leap(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

pub(crate) fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn valid_date(year: u32, month: u32, day: u32) -> bool {
    (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month)
}

/// An S7 DATE_AND_TIME (eight BCD bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dt {
    pub year: u32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub millisecond: u32,
    /// The weekday nibble as sent (python-snap7 ignores it on reading).
    pub weekday: u32,
}

impl Dt {
    pub fn is_valid(&self) -> bool {
        (1990..=2089).contains(&self.year)
            && valid_date(self.year, self.month, self.day)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60
            && self.millisecond < 1000
            && self.weekday < 16
    }
}

pub fn encode_dt(v: &Dt) -> [u8; 8] {
    let yy = if v.year >= 2000 {
        v.year - 2000
    } else {
        v.year - 1900
    };
    [
        bcd(yy),
        bcd(v.month),
        bcd(v.day),
        bcd(v.hour),
        bcd(v.minute),
        bcd(v.second),
        bcd(v.millisecond / 10),
        (v.millisecond % 10 * 16 + v.weekday) as u8,
    ]
}

pub fn decode_dt(b: &[u8]) -> Option<Dt> {
    let [a, b1, c, d, e, f, g, h] = <[u8; 8]>::try_from(b).ok()?;
    let yy = unbcd(a)?;
    let v = Dt {
        year: if yy < 90 { 2000 + yy } else { 1900 + yy },
        month: unbcd(b1)?,
        day: unbcd(c)?,
        hour: unbcd(d)?,
        minute: unbcd(e)?,
        second: unbcd(f)?,
        millisecond: unbcd(g)? * 10 + u32::from(h / 16),
        weekday: u32::from(h % 16),
    };
    (h / 16 <= 9 && v.is_valid()).then_some(v)
}

/// An S7 DTL (12 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dtl {
    pub year: u32,
    pub month: u32,
    pub day: u32,
    pub weekday: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub nanosecond: u32,
}

impl Dtl {
    fn key(&self) -> u128 {
        let m = u128::from;
        (((((m(self.month) * 32 + m(self.day)) * 24 + m(self.hour)) * 60 + m(self.minute)) * 60)
            + m(self.second))
            * 1_000_000_000
            + m(self.nanosecond)
    }

    pub fn is_valid(&self) -> bool {
        let max = Dtl {
            year: 2262,
            month: 4,
            day: 11,
            weekday: 0,
            hour: 23,
            minute: 47,
            second: 16,
            nanosecond: 854_775_807,
        };
        (1970..=2262).contains(&self.year)
            && valid_date(self.year, self.month, self.day)
            && (1..=7).contains(&self.weekday)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60
            && self.nanosecond < 1_000_000_000
            && (self.year < 2262 || self.key() <= max.key())
    }
}

pub fn encode_dtl(v: &Dtl) -> [u8; 12] {
    let y = (v.year as u16).to_be_bytes();
    let n = v.nanosecond.to_be_bytes();
    [
        y[0],
        y[1],
        v.month as u8,
        v.day as u8,
        v.weekday as u8,
        v.hour as u8,
        v.minute as u8,
        v.second as u8,
        n[0],
        n[1],
        n[2],
        n[3],
    ]
}

pub fn decode_dtl(b: &[u8]) -> Option<Dtl> {
    if b.len() != 12 {
        return None;
    }
    let v = Dtl {
        year: u32::from(u16::from_be_bytes([b[0], b[1]])),
        month: u32::from(b[2]),
        day: u32::from(b[3]),
        weekday: u32::from(b[4]),
        hour: u32::from(b[5]),
        minute: u32::from(b[6]),
        second: u32::from(b[7]),
        nanosecond: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
    };
    v.is_valid().then_some(v)
}

fn s5_base_ms(base: u32) -> u32 {
    match base {
        0 => 10,
        1 => 100,
        2 => 1000,
        _ => 10000,
    }
}

/// S5TIME in milliseconds.
pub fn decode_s5time(b: &[u8]) -> Option<u32> {
    let [hi, lo] = <[u8; 2]>::try_from(b).ok()?;
    if hi % 16 <= 9 && lo / 16 <= 9 && lo % 16 <= 9 {
        Some(
            (u32::from(hi % 16) * 100 + u32::from(lo / 16) * 10 + u32::from(lo % 16))
                * s5_base_ms(u32::from(hi / 16 % 4)),
        )
    } else {
        None
    }
}

/// S5TIME of `ms` milliseconds, rounded down to the largest base that fits (at most 9990 s).
pub fn encode_s5time(ms: u32) -> [u8; 2] {
    let base = if ms / 10 <= 999 {
        0
    } else if ms / 100 <= 999 {
        1
    } else if ms / 1000 <= 999 {
        2
    } else {
        3
    };
    let count = ms / s5_base_ms(base);
    [
        (base * 16 + count / 100) as u8,
        (count / 10 % 10 * 16 + count % 10) as u8,
    ]
}

/// D#2168-12-31: days after 1990-01-01.
pub const DATE_MAX_DAYS: u32 = 65378;
pub const TOD_MAX_MS: u32 = 86_399_999;
pub const LTOD_MAX_NS: u64 = 86_399_999_999_999;
/// LDT#2262-04-11-23:47:16.854775807.
pub const LDT_MAX_NS: u64 = 9_223_372_036_854_775_807;

fn unsigned(k: usize, bytes: &[u8], ok: impl Fn(u128) -> bool) -> Option<u128> {
    (bytes.len() == k && ok(be_val(bytes))).then(|| be_val(bytes))
}

/// DATE: days since 1990-01-01.
pub fn decode_date(b: &[u8]) -> Option<u32> {
    unsigned(2, b, |v| v <= u128::from(DATE_MAX_DAYS)).map(|v| v as u32)
}
pub fn encode_date(days: u32) -> Vec<u8> {
    be_n(2, u128::from(days))
}
/// TIME_OF_DAY: milliseconds since midnight.
pub fn decode_tod(b: &[u8]) -> Option<u32> {
    unsigned(4, b, |v| v <= u128::from(TOD_MAX_MS)).map(|v| v as u32)
}
pub fn encode_tod(ms: u32) -> Vec<u8> {
    be_n(4, u128::from(ms))
}
/// LTIME_OF_DAY: nanoseconds since midnight.
pub fn decode_ltod(b: &[u8]) -> Option<u64> {
    unsigned(8, b, |v| v <= u128::from(LTOD_MAX_NS)).map(|v| v as u64)
}
pub fn encode_ltod(ns: u64) -> Vec<u8> {
    be_n(8, u128::from(ns))
}
/// LDT: nanoseconds since 1970-01-01.
pub fn decode_ldt(b: &[u8]) -> Option<u64> {
    unsigned(8, b, |v| v <= u128::from(LDT_MAX_NS)).map(|v| v as u64)
}
pub fn encode_ldt(ns: u64) -> Vec<u8> {
    be_n(8, u128::from(ns))
}
pub fn decode_char(b: &[u8]) -> Option<u8> {
    unsigned(1, b, |_| true).map(|v| v as u8)
}
/// WCHAR: one UTF-16 unit that is not a surrogate.
pub fn decode_wchar(b: &[u8]) -> Option<u16> {
    unsigned(2, b, |c| !(0xd800..=0xdfff).contains(&c)).map(|v| v as u16)
}
/// TIME: signed milliseconds.
pub fn decode_time(b: &[u8]) -> Option<i32> {
    Some(i32::from_be_bytes(b.try_into().ok()?))
}
pub fn encode_time(ms: i32) -> [u8; 4] {
    ms.to_be_bytes()
}
/// LTIME: signed nanoseconds.
pub fn decode_ltime(b: &[u8]) -> Option<i64> {
    Some(i64::from_be_bytes(b.try_into().ok()?))
}
pub fn encode_ltime(ns: i64) -> [u8; 8] {
    ns.to_be_bytes()
}
