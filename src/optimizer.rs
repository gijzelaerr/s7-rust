//! python-snap7's multi-variable read optimizer (`snap7/optimizer.py`), a port of s7-lean's
//! `Optimizer`: items are sorted, merged into contiguous blocks when they share a
//! byte-addressed area and lie close together, oversized blocks are split at item boundaries,
//! and blocks are packed greedily into packets that fit the negotiated PDU.

use std::cmp::Ordering;

/// One item to read. `index` is the caller's position of the item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadItem {
    pub area: u8,
    pub db: u16,
    pub offset: u64,
    pub bit: u8,
    pub length: u64,
    pub index: usize,
}

impl ReadItem {
    fn end(&self) -> u64 {
        self.offset + self.length
    }
}

/// A contiguous range read with one address specification, and the items it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadBlock {
    pub area: u8,
    pub db: u16,
    pub start: u64,
    pub length: u64,
    pub items: Vec<ReadItem>,
}

impl ReadBlock {
    fn of_item(i: &ReadItem) -> ReadBlock {
        ReadBlock {
            area: i.area,
            db: i.db,
            start: i.offset,
            length: i.length,
            items: vec![*i],
        }
    }

    fn end(&self) -> u64 {
        self.start + self.length
    }

    /// `extract_results` for one of the block's items, from the block's reply `buffer`.
    pub fn extract<'a>(&self, buffer: &'a [u8], item: &ReadItem) -> &'a [u8] {
        let from = (item.offset.saturating_sub(self.start) as usize).min(buffer.len());
        let to = from.saturating_add(item.length as usize).min(buffer.len());
        &buffer[from..to]
    }
}

/// Process inputs, outputs, markers and data blocks; counters and timers are never merged.
fn mergeable(area: u8) -> bool {
    matches!(area, 0x81..=0x84)
}

fn before(a: &ReadItem, b: &ReadItem) -> bool {
    if a.area != b.area {
        a.area < b.area
    } else if a.db != b.db {
        a.db < b.db
    } else if a.offset != b.offset {
        a.offset < b.offset
    } else if a.bit != b.bit {
        a.bit < b.bit
    } else {
        b.length <= a.length
    }
}

/// `sort_items`: by area, DB, offset, bit, then longer first; stable.
pub fn sort_items(items: &mut [ReadItem]) {
    items.sort_by(|a, b| match (before(a, b), before(b, a)) {
        (true, true) | (false, false) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
    });
}

/// `merge_items` on sorted items.
pub fn merge_items(max_gap: u64, max_block: u64, items: &[ReadItem]) -> Vec<ReadBlock> {
    let mut blocks: Vec<ReadBlock> = Vec::new();
    for i in items {
        if let Some(b) = blocks.last_mut() {
            let end = b.end().max(i.end());
            if i.area == b.area
                && i.db == b.db
                && mergeable(b.area)
                && i.offset <= b.end() + max_gap
                && end - b.start <= max_block
            {
                b.length = end - b.start;
                b.items.push(*i);
                continue;
            }
        }
        blocks.push(ReadBlock::of_item(i));
    }
    blocks
}

/// `_split_block`: a block longer than `max_block` split at item boundaries.
pub fn split_block(max_block: u64, b: &ReadBlock) -> Vec<ReadBlock> {
    if b.length <= max_block {
        return vec![b.clone()];
    }
    let Some(first) = b.items.first() else {
        return Vec::new();
    };
    let sub = |start: u64, stop: u64, items: Vec<ReadItem>| ReadBlock {
        area: b.area,
        db: b.db,
        start,
        length: stop.saturating_sub(start),
        items,
    };
    let mut out = Vec::new();
    let (mut start, mut stop) = (first.offset, first.offset);
    let mut current: Vec<ReadItem> = Vec::new();
    for i in &b.items {
        let new_stop = stop.max(i.end());
        if !current.is_empty() && new_stop.saturating_sub(start) > max_block {
            out.push(sub(start, stop, std::mem::take(&mut current)));
            start = i.offset;
            stop = i.end();
        } else {
            stop = new_stop;
        }
        current.push(*i);
    }
    if !current.is_empty() {
        out.push(sub(start, stop, current));
    }
    out
}

fn request_cost(n: usize) -> u64 {
    14 + 12 * n as u64
}

fn reply_cost(blocks: &[ReadBlock]) -> u64 {
    14 + blocks
        .iter()
        .map(|b| 4 + b.length + b.length % 2)
        .sum::<u64>()
}

/// `packetize`: split oversized blocks, then pack them greedily into packets of at most
/// `max_items` blocks whose request and reply fit `pdu` bytes.
pub fn packetize(pdu: u64, max_items: usize, blocks: &[ReadBlock]) -> Vec<Vec<ReadBlock>> {
    let mut packets = Vec::new();
    let mut current: Vec<ReadBlock> = Vec::new();
    for b in blocks
        .iter()
        .flat_map(|b| split_block(pdu.saturating_sub(18), b))
    {
        current.push(b);
        let fits = request_cost(current.len()) <= pdu
            && reply_cost(&current) <= pdu
            && current.len() - 1 < max_items;
        if current.len() > 1 && !fits {
            let b = current.pop().unwrap_or_else(|| unreachable!());
            packets.push(std::mem::replace(&mut current, vec![b]));
        }
    }
    if !current.is_empty() {
        packets.push(current);
    }
    packets
}

/// The whole plan for a list of items, as `_read_multi_vars_optimized` builds it.
pub fn plan(
    max_gap: u64,
    max_block: u64,
    pdu: u64,
    max_items: usize,
    items: &[ReadItem],
) -> Vec<Vec<ReadBlock>> {
    let mut sorted = items.to_vec();
    sort_items(&mut sorted);
    packetize(pdu, max_items, &merge_items(max_gap, max_block, &sorted))
}
