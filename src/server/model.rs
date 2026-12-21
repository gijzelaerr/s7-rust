//! python-snap7's `Server._process_request` and one turn of `_handle_client`, a port of
//! s7-lean's `Server` model: no I/O, so the network server and the conformance oracle run the
//! same code.

use crate::userdata::PlcDateTime;

/// The server's clock reading (what `datetime.now()` gives python-snap7).
pub type Clock = PlcDateTime;

/// A registered area: the wire area code and DB number (the index for other areas), its bytes,
/// and whether client writes are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Area {
    pub code: u8,
    pub index: u32,
    pub data: Vec<u8>,
    pub read_only: bool,
}

/// The state every client shares: the CPU state (0 unknown, 4 STOP, 8 RUN) and the areas.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shared {
    pub cpu: u8,
    pub areas: Vec<Area>,
}

/// An upload in progress: the DB and the bytes sent so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upload {
    pub block: u32,
    pub offset: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    StartAck,
    Fragment,
    Finish,
}

/// A download in progress, driven by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    block: u32,
    data: Vec<u8>,
    max_size: i64,
    /// The MC7 size the request declared.
    mc7: i64,
    phase: Phase,
    sequence: u16,
}

/// One client's upload and download.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientState {
    pub upload: Option<Upload>,
    pub download: Option<Download>,
}

fn be16(n: usize) -> [u8; 2] {
    [(n / 256) as u8, n as u8]
}

fn be32(n: usize) -> [u8; 4] {
    (n as u32).to_be_bytes()
}

fn val16(h: u8, l: u8) -> usize {
    usize::from(h) * 256 + usize::from(l)
}

fn get(p: &[u8], i: usize) -> u8 {
    p.get(i).copied().unwrap_or(0)
}

fn slice(p: &[u8], from: usize, n: usize) -> &[u8] {
    let a = from.min(p.len());
    &p[a..(a + n).min(p.len())]
}

impl Shared {
    fn lookup(&self, code: u8, index: u32) -> Option<&Area> {
        self.areas
            .iter()
            .find(|a| a.code == code && a.index == index)
    }

    fn lookup_mut(&mut self, code: u8, index: u32) -> Option<&mut Area> {
        self.areas
            .iter_mut()
            .find(|a| a.code == code && a.index == index)
    }

    /// `_read_from_memory_area`: the return code and the bytes.
    pub fn read_area(&self, code: u8, index: u32, start: usize, count: usize) -> (u8, Vec<u8>) {
        match self.lookup(code, index) {
            None => (0x0a, Vec::new()),
            Some(a) => {
                if start.saturating_add(count) > a.data.len() {
                    (0x05, Vec::new())
                } else {
                    (0xff, a.data[start..start + count].to_vec())
                }
            }
        }
    }

    /// `_write_item_to_memory_area`: nothing is written unless the whole item fits.
    pub fn write_item(&mut self, code: u8, index: u32, start: usize, w: &[u8]) -> u8 {
        match self.lookup_mut(code, index) {
            None => 0x0a,
            Some(a) if a.read_only => 0x03,
            Some(a) => {
                if start.saturating_add(w.len()) > a.data.len() {
                    0x05
                } else {
                    a.data[start..start + w.len()].copy_from_slice(w);
                    0xff
                }
            }
        }
    }

    fn write_bit(&mut self, code: u8, index: u32, start: usize, bit: u32, w: &[u8]) -> u8 {
        match self.lookup_mut(code, index) {
            None => 0x0a,
            Some(a) if a.read_only => 0x03,
            Some(a) => match w.first() {
                None => 0x07,
                Some(v) => {
                    if start >= a.data.len() {
                        0x05
                    } else {
                        let mask = 1u8 << (bit % 8);
                        if v & 1 == 1 {
                            a.data[start] |= mask;
                        } else {
                            a.data[start] &= !mask;
                        }
                        0xff
                    }
                }
            },
        }
    }
}

/// One item a client read or wrote, or tried to: the wire area code, the DB number (0 for the
/// other areas), the first byte, the bit of a BIT item, the size in bytes, the word length and
/// the item's return code (0xFF: success).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    pub write: bool,
    pub area: u8,
    pub index: u32,
    pub start: usize,
    pub bit: u32,
    pub size: usize,
    pub word_length: u8,
    pub result: u8,
}

/// The calls the job handling makes for each read or write item.
pub trait ItemHooks {
    /// Whether [`ItemHooks::rw`] serves the items instead of the registered areas.
    fn serves_items(&self) -> bool {
        false
    }

    /// Serve an item instead of the areas: a read fills `data` (for a BIT item, the whole byte
    /// at `start`; the server takes the bit), a write gets the bytes (for a BIT item, one byte
    /// holding 0 or 1). False answers "object does not exist".
    fn rw(&mut self, access: &Access, data: &mut [u8]) -> bool {
        let _ = (access, data);
        false
    }

    /// Sees each answered item.
    fn after(&mut self, access: &Access) {
        let _ = access;
    }
}

/// No hooks: the registered areas serve every item.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHooks;

impl ItemHooks for NoHooks {}

#[derive(Debug, Clone, Copy)]
struct Spec {
    word_len: u8,
    count: usize,
    db: u32,
    area: u8,
    start: usize,
    bit: u32,
}

const DEFAULT_SPEC: Spec = Spec {
    word_len: 0,
    count: 0,
    db: 0,
    area: 0x84,
    start: 0,
    bit: 0,
};

fn parse_spec(c: &[u8]) -> Option<Spec> {
    let [_, _, _, wl, c1, c2, d1, d2, area, a1, a2, a3] = *c else {
        return None;
    };
    if ![0x81, 0x82, 0x83, 0x84, 0x1c, 0x1d].contains(&area) {
        return None;
    }
    let address = usize::from(a1) * 65536 + usize::from(a2) * 256 + usize::from(a3);
    Some(Spec {
        word_len: wl,
        count: val16(c1, c2),
        db: val16(d1, d2) as u32,
        area,
        start: if wl == 0x1c || wl == 0x1d {
            address * 2
        } else {
            address / 8
        },
        bit: if wl == 0x01 { (address % 8) as u32 } else { 0 },
    })
}

impl Spec {
    fn access(&self, write: bool, size: usize, result: u8) -> Access {
        Access {
            write,
            area: self.area,
            index: self.db,
            start: self.start,
            bit: self.bit,
            size,
            word_length: self.word_len,
            result,
        }
    }
}

fn read_item(m: &Shared, h: &mut dyn ItemHooks, spec: &Spec) -> (u8, Vec<u8>) {
    let count = byte_count(spec.word_len, spec.count);
    let (rc, data) = if h.serves_items() {
        if count > 65535 {
            (0x05, Vec::new())
        } else {
            let mut data = vec![0; count];
            if h.rw(&spec.access(false, count, 0xff), &mut data) {
                (0xff, data)
            } else {
                (0x0a, Vec::new())
            }
        }
    } else {
        m.read_area(spec.area, spec.db, spec.start, count)
    };
    h.after(&spec.access(false, count, rc));
    (rc, data)
}

fn byte_count(word_len: u8, count: usize) -> usize {
    match word_len {
        0x1d | 0x1c | 0x04 | 0x05 => count * 2,
        0x06..=0x08 => count * 4,
        0x01 => 1,
        _ => count,
    }
}

fn spec_chunks(n: usize, bytes: &[u8]) -> Vec<&[u8]> {
    bytes
        .as_chunks::<12>()
        .0
        .iter()
        .take(n)
        .map(|c| c.as_slice())
        .collect()
}

struct Request<'a> {
    pdu_type: u8,
    sequence: usize,
    parameters: &'a [u8],
    data: &'a [u8],
}

fn parse_request(pdu: &[u8]) -> Option<Request<'_>> {
    let [p0, t, _, _, s1, s2, pl1, pl2, dl1, dl2, rest @ ..] = pdu else {
        return None;
    };
    if *p0 != 0x32 {
        return None;
    }
    let pl = val16(*pl1, *pl2);
    if rest.len() != pl + val16(*dl1, *dl2) {
        return None;
    }
    Some(Request {
        pdu_type: *t,
        sequence: val16(*s1, *s2),
        parameters: &rest[..pl],
        data: &rest[pl..],
    })
}

fn section_data(d: &[u8]) -> Vec<u8> {
    let [_, ts, l1, l2, rest @ ..] = d else {
        return Vec::new();
    };
    let n = val16(*l1, *l2);
    let n = if [0x00, 0x03, 0x06, 0x07, 0x09].contains(ts) {
        n
    } else {
        n / 8
    };
    rest[..n.min(rest.len())].to_vec()
}

/// `_build_error_response`.
fn error_reply(sequence: usize, code: usize) -> Vec<u8> {
    let s = be16(sequence);
    let c = be16(code);
    vec![0x32, 0x02, 0x00, 0x00, s[0], s[1], 0, 0, 0, 0, c[0], c[1]]
}

fn ack_data(sequence: usize, parameters: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x32, 0x03, 0x00, 0x00];
    out.extend_from_slice(&be16(sequence));
    out.extend_from_slice(&be16(parameters.len()));
    out.extend_from_slice(&be16(data.len()));
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(parameters);
    out.extend_from_slice(data);
    out
}

fn bit_of(b: u8, bit: u32) -> u8 {
    b >> (bit % 8) & 1
}

fn read_item_bytes(m: &Shared, h: &mut dyn ItemHooks, spec: &Spec, last: bool) -> Option<Vec<u8>> {
    let (rc, data) = read_item(m, h, spec);
    if rc != 0xff {
        return Some(vec![rc, 0, 0, 0]);
    }
    if spec.word_len == 0x01 {
        let v = data.first().map_or(0, |b| bit_of(*b, spec.bit));
        let mut out = vec![0xff, 0x03, 0x00, 0x01, v];
        if !last {
            out.push(0);
        }
        return Some(out);
    }
    if data.len() * 8 > 65535 {
        return None;
    }
    let mut out = vec![0xff, 0x04];
    out.extend_from_slice(&be16(data.len() * 8));
    out.extend_from_slice(&data);
    if !last && data.len() % 2 == 1 {
        out.push(0);
    }
    Some(out)
}

fn handle_read(m: &Shared, h: &mut dyn ItemHooks, r: &Request) -> Vec<u8> {
    let p = r.parameters;
    if p.len() >= 14 && get(p, 1) > 1 {
        let specs: Vec<Spec> = spec_chunks(usize::from(get(p, 1)), &p[2..])
            .into_iter()
            .filter_map(parse_spec)
            .collect();
        let mut data = Vec::new();
        for (i, s) in specs.iter().enumerate() {
            match read_item_bytes(m, h, s, i + 1 == specs.len()) {
                Some(b) => data.extend(b),
                None => return error_reply(r.sequence, 0x8000),
            }
        }
        if data.len() > 65535 {
            return error_reply(r.sequence, 0x8000);
        }
        return ack_data(r.sequence, &[0x04, specs.len() as u8], &data);
    }
    let Some(spec) = (p.len() >= 14).then(|| parse_spec(&p[2..14])).flatten() else {
        return error_reply(r.sequence, 0x8001);
    };
    let (rc, data) = read_item(m, h, &spec);
    let is_bit = spec.word_len == 0x01;
    let data = if is_bit && rc == 0xff {
        data.first()
            .map(|b| vec![bit_of(*b, spec.bit)])
            .unwrap_or_default()
    } else {
        data
    };
    let ts = if rc != 0xff {
        0x00
    } else if is_bit {
        0x03
    } else {
        0x04
    };
    let len = if is_bit { data.len() } else { data.len() * 8 };
    if len > 65535 {
        return error_reply(r.sequence, 0x8000);
    }
    let mut d = vec![rc, ts];
    d.extend_from_slice(&be16(len));
    d.extend(data);
    ack_data(r.sequence, &[0x04, 0x01], &d)
}

fn write_one(m: &mut Shared, h: &mut dyn ItemHooks, spec: &Spec, w: &[u8]) -> u8 {
    let is_bit = spec.word_len == 0x01;
    let rc = if h.serves_items() {
        match (is_bit, w.first()) {
            (true, None) => 0x07,
            _ => {
                let mut data = if is_bit { vec![w[0] & 1] } else { w.to_vec() };
                if h.rw(&spec.access(true, data.len(), 0xff), &mut data) {
                    0xff
                } else {
                    0x0a
                }
            }
        }
    } else if is_bit {
        m.write_bit(spec.area, spec.db, spec.start, spec.bit, w)
    } else {
        m.write_item(spec.area, spec.db, spec.start, w)
    };
    h.after(&spec.access(true, if is_bit { 1 } else { w.len() }, rc));
    rc
}

fn handle_write(m: &mut Shared, h: &mut dyn ItemHooks, r: &Request) -> Vec<u8> {
    let p = r.parameters;
    if p.len() >= 14 && get(p, 1) > 1 {
        let specs: Vec<Spec> = spec_chunks(usize::from(get(p, 1)), &p[2..])
            .into_iter()
            .map(|c| parse_spec(c).unwrap_or(DEFAULT_SPEC))
            .collect();
        let d = r.data;
        let mut offset = 0usize;
        let mut rcs = Vec::new();
        for (i, spec) in specs.iter().enumerate() {
            let last = i + 1 == specs.len();
            if offset + 4 > d.len() {
                rcs.push(0x07);
                continue;
            }
            let ts = get(d, offset + 1);
            let len = val16(get(d, offset + 2), get(d, offset + 3));
            let n = if [0x03, 0x07, 0x09].contains(&ts) {
                len
            } else {
                len / 8
            };
            let w = slice(d, offset + 4, n);
            let next = offset + 4 + n + usize::from(!last && n % 2 == 1);
            rcs.push(if w.len() != n {
                0x07
            } else {
                write_one(m, h, spec, w)
            });
            offset = next;
        }
        return ack_data(r.sequence, &[0x05, specs.len() as u8], &rcs);
    }
    let Some(spec) = (p.len() >= 14).then(|| parse_spec(&p[2..14])).flatten() else {
        return error_reply(r.sequence, 0x8001);
    };
    let w = section_data(r.data);
    if w.is_empty() {
        return error_reply(r.sequence, 0x8001);
    }
    let rc = write_one(m, h, &spec, &w);
    ack_data(r.sequence, &[0x05, 0x01], &[rc])
}

fn handle_setup(r: &Request) -> Vec<u8> {
    let p = r.parameters;
    let pdu = if p.len() >= 8 { val16(p[6], p[7]) } else { 480 };
    let mut params = vec![0xf0, 0x00, 0x00, 0x01, 0x00, 0x01];
    params.extend_from_slice(&be16(pdu.min(480)));
    ack_data(r.sequence, &params, &[])
}

// USER_DATA

fn to_bcd(n: u32) -> u8 {
    (u64::from(n) / 10 * 16 + u64::from(n) % 10) as u8
}

fn from_bcd(b: u8) -> Option<u32> {
    (b / 16 <= 9 && b % 16 <= 9).then(|| u32::from(b / 16) * 10 + u32::from(b % 16))
}

fn clock_bytes(now: &Clock) -> Vec<u8> {
    vec![
        0x00,
        if now.year < 2000 { 0x19 } else { 0x20 },
        to_bcd(now.year % 100),
        to_bcd(now.month),
        to_bcd(now.day),
        to_bcd(now.hour),
        to_bcd(now.minute),
        to_bcd(now.second),
        to_bcd(now.millisecond / 10),
        (u64::from(now.millisecond % 10) * 16 + u64::from(now.weekday)) as u8,
    ]
}

fn clock_valid(raw: &[u8]) -> bool {
    let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9] = *raw else {
        return false;
    };
    if !(b0 == 0 && (b1 == 0x19 || b1 == 0x20) && b9 / 16 <= 9 && (1..=7).contains(&(b9 % 16))) {
        return false;
    }
    let (Some(_), Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) = (
        from_bcd(b8),
        from_bcd(b2),
        from_bcd(b3),
        from_bcd(b4),
        from_bcd(b5),
        from_bcd(b6),
        from_bcd(b7),
    ) else {
        return false;
    };
    let year = if y < 90 { 2000 + y } else { 1900 + y };
    (1..=12).contains(&mo)
        && d >= 1
        && d <= crate::datetime::days_in_month(year, mo)
        && h <= 23
        && mi <= 59
        && s <= 59
}

/// `_ascii_decimal`: ASCII digits only.
fn ascii_int(raw: &[u8]) -> Option<i64> {
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(raw.iter().fold(0i64, |acc, b| {
        acc.saturating_mul(10).saturating_add(i64::from(b - b'0'))
    }))
}

fn place(d: &mut [u8], offset: usize, w: &[u8]) {
    d[offset..offset + w.len()].copy_from_slice(w);
}

fn pad_to(n: usize, pad: u8, w: &[u8]) -> Vec<u8> {
    let mut v = w[..w.len().min(n)].to_vec();
    v.resize(n, pad);
    v
}

fn szl_data(cpu: u8, id: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match id {
        0x001c => {
            let mut d = vec![0u8; 210];
            place(&mut d, 6, &pad_to(24, 0, b"SNAP7-SERVER"));
            place(&mut d, 40, &pad_to(24, 0, b"CPU 315-2 PN/DP"));
            place(&mut d, 108, &pad_to(26, 0, b"Original Siemens Equipment"));
            place(&mut d, 142, &pad_to(24, 0, b"S C-C2UR28922012"));
            place(&mut d, 176, &pad_to(32, 0, b"CPU 315-2 PN/DP"));
            out = d;
        }
        0x0011 => {
            let mlfb = pad_to(20, 0x20, b"6ES7 315-2EH14-0AB0");
            for x in [
                &be16(28)[..],
                &be16(3),
                &be16(1),
                &mlfb,
                &[0, 0, 0, 1, 0, 0],
            ] {
                out.extend_from_slice(x);
            }
            for x in [
                &be16(6)[..],
                &mlfb,
                &[0, 0, 0, 1, 0, 0],
                &be16(7),
                &[0x20; 20],
            ] {
                out.extend_from_slice(x);
            }
            out.extend_from_slice(&[0, 0, 0x56, 3, 3, 0]);
        }
        0x0131 => {
            let mut rec = Vec::new();
            for x in [&be16(1)[..], &be16(480), &be16(32), &be32(12), &be32(12)] {
                rec.extend_from_slice(x);
            }
            out.extend_from_slice(&be16(40));
            out.extend_from_slice(&be16(1));
            out.extend(pad_to(40, 0, &rec));
        }
        0x0232 => {
            for x in [be16(12), be16(1), be16(4), be16(1)] {
                out.extend_from_slice(&x);
            }
            out.extend_from_slice(&[0; 8]);
        }
        0x0424 => {
            let event = match cpu {
                8 => 0x4302,
                4 => 0x4304,
                _ => 0,
            };
            out.extend_from_slice(&be16(20));
            out.extend_from_slice(&be16(1));
            out.extend_from_slice(&be16(event));
            out.extend_from_slice(&[0xff, cpu]);
            out.extend_from_slice(&[0; 16]);
        }
        // LENTHDR 2, N_DR 7, the IDs
        0x0000 => out.extend_from_slice(&[
            0x00, 0x02, 0x00, 0x07, 0x00, 0x00, 0x00, 0x11, 0x00, 0x1c, 0x00, 0xa0, 0x01, 0x31,
            0x02, 0x32, 0x04, 0x24,
        ]),
        // the diagnostic buffer: one record, event 0x4302 at 2024-01-01 00:00:00.000 (a Monday)
        0x00a0 => {
            out.extend_from_slice(&be16(20));
            out.extend_from_slice(&be16(1));
            out.extend_from_slice(&be16(0x4302));
            out.extend_from_slice(&[0; 10]);
            out.extend_from_slice(&[0x24, 0x01, 0x01, 0, 0, 0, 0, 0x02]);
        }
        _ => return None,
    }
    Some(out)
}

fn user_data_error(sequence: usize, group: u8, sub: u8, seq: u8, code: usize) -> Vec<u8> {
    let mut out = vec![0x32, 0x07, 0x00, 0x00];
    out.extend_from_slice(&be16(sequence));
    out.extend_from_slice(&be16(12));
    out.extend_from_slice(&be16(4));
    out.extend_from_slice(&[
        0x00,
        0x01,
        0x12,
        0x08,
        0x12,
        0x80 | group,
        sub,
        seq,
        0x00,
        0x00,
    ]);
    out.extend_from_slice(&be16(code));
    out.extend_from_slice(&[0x0a, 0x00, 0x00, 0x00]);
    out
}

fn user_data_reply(sequence: usize, group: u8, sub: u8, seq: u8, data: Option<Vec<u8>>) -> Vec<u8> {
    let part = match data {
        None => vec![0x0a, 0x00, 0x00, 0x00],
        Some(d) => {
            if d.len() + 4 > 65535 {
                return user_data_error(sequence, group, sub, seq, 0x8000);
            }
            let mut s = vec![0xff, 0x09];
            s.extend_from_slice(&be16(d.len()));
            s.extend(d);
            s
        }
    };
    let mut out = vec![0x32, 0x07, 0x00, 0x00];
    out.extend_from_slice(&be16(sequence));
    out.extend_from_slice(&be16(12));
    out.extend_from_slice(&be16(part.len()));
    out.extend_from_slice(&[
        0x00,
        0x01,
        0x12,
        0x08,
        0x12,
        0x80 | group,
        sub,
        seq,
        0x00,
        0x00,
        0x00,
        0x00,
    ]);
    out.extend(part);
    out
}

fn db_numbers(m: &Shared) -> Vec<u32> {
    m.areas
        .iter()
        .filter(|a| a.code == 0x84)
        .map(|a| a.index)
        .collect()
}

fn list_all(m: &Shared) -> Option<Vec<u8>> {
    let n = db_numbers(m).len();
    if n > 65535 {
        return None;
    }
    let mut out = Vec::new();
    for t in [0x38u8, 0x45, 0x43, 0x41, 0x42, 0x44, 0x46] {
        out.extend_from_slice(&[0x30, t]);
        out.extend_from_slice(&be16(if t == 0x41 { n } else { 0 }));
    }
    Some(out)
}

fn list_of_type(m: &Shared, raw: &[u8]) -> Option<Vec<u8>> {
    let target = match raw {
        [0x30, t, ..] => *t,
        [t, ..] => *t,
        [] => 0x41,
    };
    if target != 0x41 {
        return Some(Vec::new());
    }
    let mut dbs = db_numbers(m);
    dbs.sort_unstable();
    if dbs.iter().any(|&n| n > 65535) {
        return None;
    }
    Some(
        dbs.iter()
            .flat_map(|&n| {
                let b = be16(n as usize);
                [b[0], b[1], 0, 0]
            })
            .collect(),
    )
}

fn block_info_target(raw: &[u8]) -> (u8, i64) {
    match raw {
        [0x30, t, rest @ ..] if raw.len() >= 8 => (*t, ascii_int(slice(rest, 0, 5)).unwrap_or(1)),
        [t, h, l, ..] => (*t, val16(*h, *l) as i64),
        _ => (0x41, 1),
    }
}

fn block_info(m: &Shared, raw: &[u8]) -> Result<Vec<u8>, usize> {
    let (t, num) = block_info_target(raw);
    if t != 0x41 || num < 0 {
        return Err(0x8104);
    }
    let index = u32::try_from(num).map_err(|_| 0x8104usize)?;
    let a = m.lookup(0x84, index).ok_or(0x8104usize)?;
    let size = a.data.len();
    if num > 65535 || size > 65535 {
        return Err(0x8000);
    }
    let mut d = vec![0u8; 78];
    place(&mut d, 0, &[0x30, 0x41]);
    let mut w = vec![0x41];
    w.extend_from_slice(&be16(num as usize));
    w.extend_from_slice(&be32(size));
    place(&mut d, 11, &w);
    let mut w = be16(size).to_vec();
    w.extend_from_slice(b"SNAP7EMUEMULATORDB");
    place(&mut d, 40, &w);
    place(&mut d, 66, &[1]);
    Ok(d)
}

fn user_data_answer(
    now: &Clock,
    cpu: u8,
    m: &Shared,
    group: u8,
    sub: u8,
    data: &[u8],
) -> Result<Option<Vec<u8>>, usize> {
    let raw = (!data.is_empty()).then(|| section_data(data));
    let need = || raw.clone().ok_or(0x8000usize);
    let opt = |x: Option<Vec<u8>>| x.map(Some).ok_or(0x8000usize);
    match (group, sub) {
        (3, 1) => opt(list_all(m)),
        (3, 2) => opt(list_of_type(m, &need()?)),
        (3, 3) => block_info(m, &need()?).map(Some),
        (4, _) => {
            let raw = need()?;
            let (id, index) = match raw[..] {
                [a, b, c, d, ..] => (val16(a, b), val16(c, d)),
                _ => (0, 0),
            };
            let d = szl_data(cpu, id).ok_or(0x8104usize)?;
            let mut out = be16(id).to_vec();
            out.extend_from_slice(&be16(index));
            out.extend(d);
            Ok(Some(out))
        }
        (7, 1) => Ok(Some(clock_bytes(now))),
        (7, 2) => {
            if clock_valid(&need()?) {
                Ok(None)
            } else {
                Err(0x8104)
            }
        }
        (5, _) => Ok(None),
        _ => Err(0x8104),
    }
}

fn handle_user_data(now: &Clock, m: &Shared, r: &Request) -> Vec<u8> {
    let p = r.parameters;
    if p.len() < 8 {
        return user_data_error(r.sequence, 0, 0, 0, 0x8104);
    }
    let (group, sub, seq) = (p[5] & 0x0f, p[6], p[7]);
    match user_data_answer(now, m.cpu, m, group, sub, r.data) {
        Ok(d) => user_data_reply(r.sequence, group, sub, seq, d),
        Err(code) => user_data_error(r.sequence, group, sub, seq, code),
    }
}

// PLC control, upload and download

fn occurs(needle: &[u8], hay: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn control_starts(params: &[u8]) -> bool {
    occurs(b"P_PROGRAM", params)
        || !(occurs(b"_MODU", params) || occurs(b"_GARB", params) || occurs(b"_DELE", params))
}

fn digits5(n: u64) -> Vec<u8> {
    format!("{n:05}").into_bytes()
}

fn start_upload(m: &Shared, c: &mut ClientState, sequence: usize, p: &[u8]) -> Vec<u8> {
    if !(p.len() == 18
        && p[0] == 0x1d
        && p[8] == 9
        && p[9] == 0x5f
        && p[10] == 0x30
        && p[17] == 0x41)
    {
        return error_reply(sequence, 0x8104);
    }
    let Some(num) = ascii_int(&p[12..17]) else {
        return error_reply(sequence, 0x8104);
    };
    if p[11] != 0x41 || num < 0 {
        return error_reply(sequence, 0xd209);
    }
    let Some(a) = m.lookup(0x84, num as u32) else {
        return error_reply(sequence, 0xd209);
    };
    let mut params = vec![0x1d, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
    params.extend(digits5(36 + a.data.len() as u64 + BLOCK_FOOTER_SIZE as u64));
    c.upload = Some(Upload {
        block: num as u32,
        offset: 0,
    });
    ack_data(sequence, &params, &[])
}

/// The footer an uploaded block ends with: Snap7's `TS7BlockFooter` (src/core/s7_types.h in
/// davenardella/snap7).
const BLOCK_FOOTER_SIZE: usize = 56;

/// The 36-byte header of a block with `size` bytes of MC7 code and the footer.
fn compact_header(block: u32, size: usize) -> Option<Vec<u8>> {
    if block > 65535 || size > 65535 {
        return None;
    }
    let mut h = vec![0, 0, 1, 0, 5, 0x0a];
    h.extend_from_slice(&be16(block as usize));
    h.extend_from_slice(&be32(36 + size + BLOCK_FOOTER_SIZE));
    h.extend_from_slice(&[0; 22]);
    h.extend_from_slice(&be16(size));
    Some(h)
}

fn upload(m: &Shared, c: &mut ClientState, sequence: usize, p: &[u8]) -> Vec<u8> {
    let Some(u) = c.upload else {
        return error_reply(sequence, 0x8104);
    };
    if !(p.len() == 8 && p[0] == 0x1e && p[7] == 1) {
        return error_reply(sequence, 0x8104);
    }
    let code: &[u8] = m.lookup(0x84, u.block).map_or(&[], |a| &a.data);
    let mut block = code.to_vec();
    block.extend_from_slice(&[0; BLOCK_FOOTER_SIZE]);
    let header = if u.offset == 0 {
        compact_header(u.block, code.len())
    } else {
        Some(Vec::new())
    };
    let Some(mut payload) = header else {
        return error_reply(sequence, 0x8000);
    };
    let chunk = slice(&block, u.offset, 462 - payload.len());
    let offset = u.offset + chunk.len();
    payload.extend_from_slice(chunk);
    let mut data = be16(payload.len()).to_vec();
    data.extend_from_slice(&[0, 0xfb]);
    data.extend(payload);
    let more = u8::from(offset < block.len());
    c.upload = Some(Upload {
        block: u.block,
        offset,
    });
    ack_data(sequence, &[0x1e, more], &data)
}

fn end_upload(m: &Shared, c: &mut ClientState, sequence: usize, p: &[u8]) -> Vec<u8> {
    let Some(u) = c.upload else {
        return error_reply(sequence, 0x8104);
    };
    if !(p.len() == 8 && p[0] == 0x1f && p[7] == 1) {
        return error_reply(sequence, 0x8104);
    }
    let Some(a) = m.lookup(0x84, u.block) else {
        return error_reply(sequence, 0x8000);
    };
    if u.offset < a.data.len() + BLOCK_FOOTER_SIZE {
        return error_reply(sequence, 0x8104);
    }
    c.upload = None;
    ack_data(sequence, &[0x1f], &[])
}

fn request_download(
    m: &Shared,
    c: &mut ClientState,
    sequence: usize,
    p: &[u8],
    data: &[u8],
) -> Vec<u8> {
    if !(p.len() == 32
        && p[..8] == [0x1a, 0, 1, 0, 0, 0, 0, 0]
        && p[8..11] == [0x09, 0x5f, 0x30]
        && p[17..20] == [0x50, 0x0d, 0x31]
        && data.is_empty())
    {
        return error_reply(sequence, 0x8104);
    }
    let (Some(num), Some(declared), Some(mc7)) = (
        ascii_int(&p[12..17]),
        ascii_int(&p[20..26]),
        ascii_int(&p[26..32]),
    ) else {
        return error_reply(sequence, 0x8104);
    };
    if p[11] != 0x41 || num < 0 {
        return error_reply(sequence, 0x8104);
    }
    let Some(a) = m.lookup(0x84, num as u32) else {
        return error_reply(sequence, 0x8104);
    };
    // Bytes that fit the DB are stored as they are; a larger download must be a block whose MC7 code fits.
    let cap = a.data.len() as i64;
    if mc7 > declared || !(declared <= cap || (mc7 <= cap && declared >= mc7 + 36)) {
        return error_reply(sequence, 0x8104);
    }
    c.download = Some(Download {
        block: num as u32,
        data: Vec::new(),
        max_size: declared,
        mc7,
        phase: Phase::StartAck,
        sequence: sequence as u16,
    });
    ack_data(sequence, &[0x1a], &[])
}

/// Whether downloaded bytes are a DB block: a compact header (format 1, language DB) declaring `mc7` bytes of MC7
/// code, which the bytes hold after the header.
fn is_block(data: &[u8], mc7: i64) -> bool {
    mc7 >= 0
        && data.len() as i64 >= 36 + mc7
        && data[2] == 1
        && data[4] == 5
        && val16(data[34], data[35]) as i64 == mc7
}

/// What a download stores at the start of its DB: a block's MC7 code, other bytes as they are.
fn downloaded_bytes(d: &Download) -> &[u8] {
    if is_block(&d.data, d.mc7) {
        &d.data[36..36 + d.mc7 as usize]
    } else {
        &d.data
    }
}

fn service_request(d: &mut Download, function: u8) -> Vec<u8> {
    d.sequence = d.sequence.wrapping_add(1);
    let mut params = vec![function, 0, 0, 0, 0, 0, 0, 0, 0x09, 0x5f, 0x30, 0x41];
    params.extend(digits5(u64::from(d.block)));
    params.push(0x50);
    let mut out = vec![0x32, 0x01, 0x00, 0x00];
    out.extend_from_slice(&d.sequence.to_be_bytes());
    out.extend_from_slice(&be16(params.len()));
    out.extend_from_slice(&be16(0));
    out.extend(params);
    out
}

fn check_ack<'a>(d: &Download, pdu: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    let pl = val16(get(pdu, 6), get(pdu, 7));
    let dl = val16(get(pdu, 8), get(pdu, 9));
    if pdu.len() < 12
        || pdu[..2] != [0x32, 0x03]
        || val16(pdu[4], pdu[5]) != usize::from(d.sequence)
        || val16(pdu[10], pdu[11]) != 0
        || pdu.len() != 12 + pl + dl
    {
        return None;
    }
    Some((&pdu[12..12 + pl], &pdu[12 + pl..]))
}

/// `_handle_download_response`; `None` is no reply. Any refusal ends the download.
fn download_response(m: &mut Shared, c: &mut ClientState, pdu: &[u8]) -> Option<Vec<u8>> {
    let sequence = if pdu.len() >= 6 {
        val16(pdu[4], pdu[5])
    } else {
        0
    };
    let reject = |c: &mut ClientState| {
        c.download = None;
        Some(error_reply(sequence, 0x8104))
    };
    let Some(mut d) = c.download.clone() else {
        return reject(c);
    };
    let Some((params, data)) = check_ack(&d, pdu) else {
        return reject(c);
    };
    match d.phase {
        Phase::StartAck => reject(c),
        Phase::Finish => {
            if params != [0x1c] || !data.is_empty() || d.data.len() as i64 != d.max_size {
                return reject(c);
            }
            let stored = downloaded_bytes(&d);
            let Some(a) = m.lookup_mut(0x84, d.block) else {
                return reject(c);
            };
            if stored.len() > a.data.len() {
                return reject(c);
            }
            a.data[..stored.len()].copy_from_slice(stored);
            c.download = None;
            None
        }
        Phase::Fragment => {
            let ([0x1b, more], [l1, l2, m1, m2, payload @ ..]) = (params, data) else {
                return reject(c);
            };
            let size = d.data.len() + payload.len();
            if *more > 1
                || val16(*m1, *m2) != 0xfb
                || val16(*l1, *l2) != payload.len()
                || payload.len() > 462
                || size as i64 > d.max_size
                || (*more == 0) != (size as i64 == d.max_size)
                || (payload.is_empty() && *more == 1)
            {
                return reject(c);
            }
            d.data.extend_from_slice(payload);
            d.phase = if *more == 0 {
                Phase::Finish
            } else {
                Phase::Fragment
            };
            let function = if d.phase == Phase::Finish { 0x1c } else { 0x1b };
            let req = service_request(&mut d, function);
            c.download = Some(d);
            Some(req)
        }
    }
}

/// `Server._process_request` for one PDU: the reply, or `None` for no reply.
pub fn handle(now: &Clock, m: &mut Shared, c: &mut ClientState, pdu: &[u8]) -> Option<Vec<u8>> {
    handle_with(now, m, c, pdu, &mut NoHooks)
}

/// [`handle`], with `hooks` called for each read or write item.
pub fn handle_with(
    now: &Clock,
    m: &mut Shared,
    c: &mut ClientState,
    pdu: &[u8],
    h: &mut dyn ItemHooks,
) -> Option<Vec<u8>> {
    if pdu.len() >= 2 && pdu[1] == 0x03 {
        return download_response(m, c, pdu);
    }
    let r = parse_request(pdu)?;
    if c.download.is_some() {
        return Some(error_reply(r.sequence, 0x8104));
    }
    if r.pdu_type == 0x07 {
        return Some(handle_user_data(now, m, &r));
    }
    let f = *r.parameters.first()?;
    let (s, p) = (r.sequence, r.parameters);
    Some(match f {
        0xf0 => handle_setup(&r),
        0x04 => handle_read(m, h, &r),
        0x05 => handle_write(m, h, &r),
        0x28 => {
            if control_starts(p) {
                m.cpu = 8;
            }
            ack_data(s, &[0x28], &[])
        }
        0x29 => {
            m.cpu = 4;
            ack_data(s, &[0x29], &[])
        }
        0x1d => start_upload(m, c, s, p),
        0x1e => upload(m, c, s, p),
        0x1f => end_upload(m, c, s, p),
        0x1a => request_download(m, c, s, p, r.data),
        0x1b | 0x1c => error_reply(s, 0x8104),
        _ => error_reply(s, 0x8001),
    })
}

/// One turn of `_handle_client`: the PDUs the server sends for `pdu` (its reply, then the
/// first fragment request right after it acknowledges a download request).
pub fn serve(now: &Clock, m: &mut Shared, c: &mut ClientState, pdu: &[u8]) -> Vec<Vec<u8>> {
    serve_with(now, m, c, pdu, &mut NoHooks)
}

/// [`serve`], with `hooks` called for each read or write item.
pub fn serve_with(
    now: &Clock,
    m: &mut Shared,
    c: &mut ClientState,
    pdu: &[u8],
    h: &mut dyn ItemHooks,
) -> Vec<Vec<u8>> {
    let mut sent: Vec<Vec<u8>> = handle_with(now, m, c, pdu, h).into_iter().collect();
    if let Some(d) = c.download.as_mut()
        && d.phase == Phase::StartAck
    {
        d.phase = Phase::Fragment;
        sent.push(service_request(d, 0x1b));
    }
    sent
}

/// The areas (wire code, DB number or 0) a read or write job's items address, for the area
/// locks; empty for any other PDU.
pub fn item_areas(pdu: &[u8]) -> Vec<(u8, u32)> {
    let Some(r) = parse_request(pdu) else {
        return Vec::new();
    };
    let p = r.parameters;
    if r.pdu_type == 0x07 || !matches!(p.first(), Some(0x04 | 0x05)) || p.len() < 14 {
        return Vec::new();
    }
    let n = usize::from(get(p, 1)).max(1);
    spec_chunks(n, &p[2..])
        .into_iter()
        .filter_map(parse_spec)
        .map(|s| (s.area, s.db))
        .collect()
}
