//! Slot 2: materialized 288-byte spot book records (0x5967d80 -> 0x5aba6e0 ->
//! 0x5968690), shared by Slot 1 `perp_dexs` books. Covers all eight children,
//! including 272-byte order records (`0x5aba080` -> `0x59689e0`), 224-byte inner
//! account map entries (`0x4da1060` -> `0x59d7fe0`), and multi-height
//! `BTreeSet<u64>` trees (`0x5330270`). Its four maps are rings or trees. See
//! RE-009-i11359-compact-spot-books, RE-009-i11359-compact-spot-books-orders
//! and RE-009-i11359-compact-book-records.
use super::{
    Stream, group,
    signature_trackers::{Collection as Columns, Reader},
    with_unit, word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::collections::{BTreeMap, BTreeSet};

const NICHE_NONE: u64 = 1 << 63;

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

type Child = Option<ReductionNode>;

fn column(rows: &[&[u8]], at: usize, width: usize) -> Child {
    let mut stream = Stream::new();
    for b in rows {
        stream.append(&b[at..at + width]);
    }
    stream.finish()
}

// Each visitor merges the same column across all parent rows and
// retains one count for every parent, including the empty ones.
struct Collection<'a> {
    items: Vec<&'a [u8]>,
    counts: Stream,
}

impl<'a> Collection<'a> {
    fn ring(reader: &mut Reader<'a>, rows: &[&[u8]], at: usize, width: usize) -> Option<Self> {
        let mut result = Self {
            items: Vec::new(),
            counts: Stream::new(),
        };
        for b in rows {
            let field = &b[at..at + 32];
            result.counts.append(&field[24..32]);
            result.items.extend(reader.records(field, width)?);
        }
        Some(result)
    }

    fn dense(
        reader: &mut Reader<'a>,
        rows: &[&[u8]],
        at: usize,
        width: usize,
        key: usize,
        size: usize,
    ) -> Option<Self> {
        let mut result = Self {
            items: Vec::new(),
            counts: Stream::new(),
        };
        for b in rows {
            let field = &b[at..];
            if field[16..24] != field[48..56] {
                return None;
            }
            result.counts.append(&field[48..56]);
            let mut seen = BTreeSet::new();
            for row in reader.vector(field, width)?.chunks_exact(width) {
                if !seen.insert(&row[key..key + size]) {
                    return None;
                }
                result.items.push(row);
            }
        }
        Some(result)
    }

    fn map(
        self,
        columns: impl FnOnce(&[&'a [u8]]) -> Option<(Child, Child)>,
    ) -> Option<ReductionNode> {
        let (key, value) = if self.items.is_empty() {
            (None, None)
        } else {
            columns(&self.items)?
        };
        Some(group([key, value, self.counts.finish()]))
    }

    fn list(
        self,
        reduce: impl FnOnce(&[&'a [u8]]) -> Option<ReductionNode>,
    ) -> Option<ReductionNode> {
        let payload = if self.items.is_empty() {
            None
        } else {
            Some(reduce(&self.items)?)
        };
        Some(group([payload, self.counts.finish()]))
    }
}

fn optional_words(rows: &[&[u8]], at: usize) -> Option<ReductionNode> {
    let mut words = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        match u32::from_le_bytes(b[at..at + 4].try_into().ok()?) {
            0 => tags.word(0),
            1 => {
                tags.word(1);
                words.append(&b[at + 8..at + 16]);
            }
            _ => return None,
        }
    }
    Some(group([words.finish(), tags.finish()]))
}

fn optional_unit_words(rows: &[&[u8]], at: usize) -> Option<ReductionNode> {
    let mut words = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        match u32::from_le_bytes(b[at..at + 4].try_into().ok()?) {
            0 => tags.word(0),
            1 => {
                tags.word(1);
                words.append(&b[at + 8..at + 16]);
            }
            _ => return None,
        }
    }
    Some(group([with_unit(words.finish()), tags.finish()]))
}

fn niche_optional_unit_words(rows: &[&[u8]], at: usize) -> ReductionNode {
    let mut words = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        let v = word(b, at);
        if v == 0 {
            tags.word(0);
        } else {
            tags.word(1);
            words.word(v);
        }
    }
    group([with_unit(words.finish()), tags.finish()])
}

fn optional_dwords(rows: &[&[u8]], at: usize) -> Option<ReductionNode> {
    let mut dwords = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        match u32::from_le_bytes(b[at..at + 4].try_into().ok()?) {
            0 => tags.word(0),
            1 => {
                tags.word(1);
                dwords.append(&b[at + 4..at + 8]);
            }
            _ => return None,
        }
    }
    Some(group([dwords.finish(), tags.finish()]))
}

fn bit_enum(rows: &[&[u8]], at: usize) -> Option<ReductionNode> {
    let mut tags = Stream::new();
    for b in rows {
        if b[at] > 1 {
            return None;
        }
        tags.word(u64::from(b[at]));
    }
    Some(group([tags.finish()]))
}

/// Shared 184-byte order core visitor `0x52071c0` (create `0x5207140`, 9 children).
fn order_core(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    // [3] +0x10 (56B, 0x44e9d30): [0] Vec<u64> (+0x30), [1] Option<u64> (+0x10), [2] Option<u64> (+0x20)
    let mut vec_u64 = Stream::new();
    let mut vec_u64_counts = Stream::new();
    for b in rows {
        let field = &b[0x30..0x48];
        vec_u64_counts.append(&field[16..24]);
        for chunk in reader.vector(field, 8)?.chunks_exact(8) {
            vec_u64.append(chunk);
        }
    }
    let child3 = group([
        Some(group([vec_u64.finish(), vec_u64_counts.finish()])),
        Some(optional_words(rows, 0x10)?),
        Some(optional_words(rows, 0x20)?),
    ]);

    // [4] +0x48 (16B, 0x44ea980): 11-arm enum (0..=10); arm 9 has qword payload at +0x50.
    let mut tif_arm9 = Stream::new();
    let mut tif_tags = Stream::new();
    for b in rows {
        let tag = word(b, 0x48);
        match tag {
            0..=8 | 10 => tif_tags.word(tag),
            9 => {
                tif_arm9.append(&b[0x50..0x58]);
                tif_tags.word(9);
            }
            _ => return None,
        }
    }
    let child4 = group([tif_arm9.finish(), tif_tags.finish()]);

    // [5] +0xa1 (17B, 0x4d3ef30): Option<[u8; 16]> (byte tag 0/1, 16B payload at +0xa2).
    let mut cloids = Stream::new();
    let mut cloid_tags = Stream::new();
    for b in rows {
        match b[0xa1] {
            0 => cloid_tags.word(0),
            1 => {
                cloids.append(&b[0xa2..0xb2]);
                cloid_tags.word(1);
            }
            _ => return None,
        }
    }
    let child5 = group([cloids.finish(), cloid_tags.finish()]);

    // [6] +0x58 (56B, 0x4d3f6e0): niche Option<0x38B> (word(+0x58) == 1<<63 is None).
    // Some -> 0x37b9710: [0] +0x20 20B Address, [1] +0x18 8B qword, [2] +0x00 Vec<32B> (0x3d69080 -> 0x37166a0).
    let mut builder_some = Vec::new();
    let mut builder_tags = Stream::new();
    for b in rows {
        if word(b, 0x58) == NICHE_NONE {
            builder_tags.word(0);
        } else {
            builder_some.push(&b[0x58..0x90]);
            builder_tags.word(1);
        }
    }
    let builder_payload = if builder_some.is_empty() {
        None
    } else {
        let mut sub_counts = Stream::new();
        let mut sub_items = Vec::new();
        for s in &builder_some {
            let field = &s[0..24];
            sub_counts.append(&field[16..24]);
            sub_items.extend(reader.vector(field, 32)?.chunks_exact(32));
        }
        let sub_payload = if sub_items.is_empty() {
            None
        } else {
            Some(group([
                column(&sub_items, 8, 20),
                column(&sub_items, 0, 8),
            ]))
        };
        Some(group([
            column(&builder_some, 0x20, 20),
            column(&builder_some, 0x18, 8),
            Some(group([sub_payload, sub_counts.finish()])),
        ]))
    };
    let child6 = group([builder_payload, builder_tags.finish()]);

    Some(group([
        column(rows, 0x98, 8),
        Some(optional_unit_words(rows, 0x00)?),
        column(rows, 0xa0, 1),
        Some(child3),
        Some(child4),
        Some(child5),
        Some(child6),
        Some(bit_enum(rows, 0xb2)?),
        with_unit(column(rows, 0x90, 8)),
    ]))
}

/// 272-byte vector element visitor `0x59689e0` (`0x5aba080` at book `+128`).
fn history_entries(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut tag0_rows = Vec::new();
    let mut tag1_rows = Vec::new();
    let mut tags = Stream::new();
    for &b in rows {
        match u32::from_le_bytes(b[0..4].try_into().ok()?) {
            2 => {
                tag0_rows.push(b);
                tags.word(0);
            }
            0 | 1 => {
                tag1_rows.push(b);
                tags.word(1);
            }
            _ => return None,
        }
    }
    let child0 = if tag0_rows.is_empty() {
        None
    } else {
        column(&tag0_rows, 8, 8)
    };
    let child1 = if tag1_rows.is_empty() {
        None
    } else {
        // 0x5206e20 (10 children)
        let mut opt_enum5_vals = Stream::new();
        let mut opt_enum5_tags = Stream::new();
        for b in &tag1_rows {
            match b[0x10d] {
                5 => opt_enum5_tags.word(0),
                v @ 0..=4 => {
                    opt_enum5_vals.word(u64::from(v));
                    opt_enum5_tags.word(1);
                }
                _ => return None,
            }
        }
        let child7 = group([
            opt_enum5_vals.finish().map(|n| group([Some(n)])),
            opt_enum5_tags.finish(),
        ]);
        let cores = tag1_rows.iter().map(|b| &b[0x20..0xd8]).collect::<Vec<_>>();
        Some(group([
            Some(optional_words(&tag1_rows, 0x00)?),
            Some(optional_words(&tag1_rows, 0x10)?),
            column(&tag1_rows, 0x10c, 1),
            with_unit(column(&tag1_rows, 0xe0, 8)),
            with_unit(column(&tag1_rows, 0xe8, 8)),
            Some(optional_dwords(&tag1_rows, 0xd8)?),
            column(&tag1_rows, 0xf8, 20),
            Some(child7),
            Some(order_core(reader, &cores)?),
            column(&tag1_rows, 0xf0, 8),
        ]))
    };
    Some(group([child0, child1, tags.finish()]))
}

/// 216-byte inner account map value visitor `0x59d7fe0` (`0x4da1060`).
fn inner_account_values(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut tag0_rows = Vec::new();
    let mut tag1_rows = Vec::new();
    let mut tags = Stream::new();
    for &b in rows {
        match u32::from_le_bytes(b[0..4].try_into().ok()?) {
            2 => {
                tag0_rows.push(&b[8..]);
                tags.word(0);
            }
            0 | 1 => {
                tag1_rows.push(b);
                tags.word(1);
            }
            _ => return None,
        }
    }
    let child0 = if tag0_rows.is_empty() {
        None
    } else {
        // 0x5aad4c0 (2 children): [0] order_core (+0x00..0xb8), [1] 3-child group (+0xc0, +0xb8, +0xc1)
        let cores = tag0_rows.iter().map(|b| &b[0..0xb8]).collect::<Vec<_>>();
        let tail = group([
            column(&tag0_rows, 0xc0, 1),
            with_unit(column(&tag0_rows, 0xb8, 8)),
            Some(bit_enum(&tag0_rows, 0xc1)?),
        ]);
        Some(group([Some(order_core(reader, &cores)?), Some(tail)]))
    };
    let child1 = if tag1_rows.is_empty() {
        None
    } else {
        // 0x59dcd70 (4 children): [0] +0xc8 niche opt, [1] +0xd0 niche opt, [2] +0x00 order_core, [3] +0xb8 0x5ab10b0
        let cores = tag1_rows.iter().map(|b| &b[0..0xb8]).collect::<Vec<_>>();
        let mut arm0 = Stream::new();
        let mut arm1 = Stream::new();
        let mut enum_tags = Stream::new();
        for b in &tag1_rows {
            match u32::from_le_bytes(b[0xb8..0xbc].try_into().ok()?) {
                0 => {
                    arm0.append(&b[0xc0..0xc8]);
                    enum_tags.word(0);
                }
                1 => {
                    arm1.append(&b[0xc0..0xc8]);
                    enum_tags.word(1);
                }
                _ => return None,
            }
        }
        let child3 = group([arm0.finish(), with_unit(arm1.finish()), enum_tags.finish()]);
        Some(group([
            Some(niche_optional_unit_words(&tag1_rows, 0xc8)),
            Some(niche_optional_unit_words(&tag1_rows, 0xd0)),
            Some(order_core(reader, &cores)?),
            Some(child3),
        ]))
    };
    Some(group([child0, child1, tags.finish()]))
}

/// One map per row, ring or tree, all merged into the same key, value and
/// count children.
fn maps<'a>(
    reader: &mut Reader<'a>,
    rows: &[&[u8]],
    at: usize,
    layout: Columns,
    reduce: impl FnOnce(&mut Reader<'a>, &[&'a [u8]], &[&'a [u8]]) -> Option<(Child, Child)>,
) -> Option<ReductionNode> {
    let (mut keys, mut values) = (Vec::new(), Vec::new());
    for b in rows {
        let mut seen = BTreeSet::new();
        for (key, value) in layout.rows(reader, &b[at..at + 32])? {
            if !seen.insert(key) {
                return None;
            }
            keys.push(key);
            values.push(value);
        }
    }
    let (key, value) = if keys.is_empty() {
        (None, None)
    } else {
        reduce(reader, &keys, &values)?
    };
    Some(group([key, value, column(rows, at + 24, 8)]))
}

fn pair(rows: &[&[u8]]) -> ReductionNode {
    group([column(rows, 8, 4), column(rows, 0, 8)])
}

fn levels(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let map = maps(reader, rows, 80, Columns::LevelPairs, |_, keys, values| {
        Some((Some(pair(keys)), column(values, 0, 8)))
    })?;
    let queue = Collection::ring(reader, rows, 48, 32)?.list(|items| {
        let mut times = Stream::new();
        for b in items {
            times.time(&b[16..28]);
        }
        Some(group([times.finish(), Some(pair(items))]))
    })?;
    let last = group([with_unit(column(rows, 112, 8)), column(rows, 120, 8)]);
    Some(group([
        Some(optional_words(rows, 0)?),
        Some(optional_words(rows, 16)?),
        Some(map),
        Some(queue),
        Some(optional_words(rows, 32)?),
        Some(last),
    ]))
}

fn sides(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let fields = rows
        .iter()
        .flat_map(|b| b[168..232].chunks_exact(32))
        .collect::<Vec<_>>();
    let map = maps(
        reader,
        &fields,
        0,
        Columns::Levels,
        |reader, keys, values| Some((column(keys, 0, 8), Some(levels(reader, values)?))),
    )?;
    // 0x5869e80 descends an extra single-child wrapper for each side.
    let mut twos = Stream::new();
    for _ in rows {
        twos.word(2);
    }
    Some(group([Some(group([Some(map)])), twos.finish()]))
}

fn dense_tables(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let table = Collection::dense(reader, rows, 56, 160, 136, 20)?.map(|items| {
        let a = Collection::dense(reader, items, 0, 32, 24, 8)?
            .map(|pairs| Some((column(pairs, 24, 8), column(pairs, 0, 16))))?;
        let b = Collection::dense(reader, items, 56, 32, 0, 16)?
            .map(|pairs| Some((column(pairs, 0, 16), column(pairs, 24, 8))))?;
        Some((column(items, 136, 20), Some(group([Some(a), Some(b)]))))
    })?;
    Some(group([Some(table)]))
}

struct U64SetWalk<'a> {
    inputs: &'a BTreeMap<u64, &'a [u8]>,
    visited: &'a mut BTreeSet<u64>,
    distinct: BTreeSet<u64>,
    count: usize,
    members: &'a mut Stream,
}

impl U64SetWalk<'_> {
    fn visit(&mut self, id: u64, height: u64, parent: u64, edge: usize) -> Option<()> {
        if id == 0 || !self.visited.insert(id) {
            return None;
        }
        let node = *self.inputs.get(&id)?;
        node.get(..0x68)?;
        let half = |off| u16::from_le_bytes(node[off..off + 2].try_into().unwrap()) as usize;
        let len = half(0x62);
        if !(1..=11).contains(&len)
            || word(node, 0) != parent
            || (parent != 0 && half(0x60) != edge)
        {
            return None;
        }
        if height > 0 {
            node.get(..0x68 + (len + 1) * 8)?;
        }
        for i in 0..=len {
            if height > 0 {
                let next = word(node, 0x68 + i * 8);
                self.visit(next, height - 1, id, i)?;
            }
            if i < len {
                let off = 8 + i * 8;
                let key = word(node, off);
                if self.distinct.len() == self.count || !self.distinct.insert(key) {
                    return None;
                }
                self.members.append(&node[off..off + 8]);
            }
        }
        Some(())
    }
}

/// Multi-height `BTreeSet<u64>` visitor (`0x5330270`) shared by `spot_books`
/// and `perp_dexs`. Walks height 0 and arbitrary positive heights in order.
pub(super) fn u64_set_rows(
    rows: &[&[u8]],
    at: usize,
    inputs: &BTreeMap<u64, &[u8]>,
) -> Option<ReductionNode> {
    let mut visited = BTreeSet::new();
    let mut members = Stream::new();
    for b in rows {
        let count = usize::try_from(word(b, at + 16)).ok()?;
        if count == 0 {
            continue;
        }
        let height = word(b, at + 8);
        if height > u64::from(count.ilog2()) || count > inputs.len().saturating_mul(11) {
            return None;
        }
        let mut walk = U64SetWalk {
            inputs,
            visited: &mut visited,
            distinct: BTreeSet::new(),
            count,
            members: &mut members,
        };
        walk.visit(word(b, at), height, 0, 0)?;
        if walk.distinct.len() != count {
            return None;
        }
    }
    Some(group([members.finish(), column(rows, at + 16, 8)]))
}

fn accounts(
    reader: &mut Reader<'_>,
    inputs: &BTreeMap<u64, &[u8]>,
    rows: &[&[u8]],
) -> Option<ReductionNode> {
    maps(
        reader,
        rows,
        232,
        Columns::Accounts,
        |reader, keys, values| {
            let set = u64_set_rows(values, 64, inputs)?;
            let queue =
                Collection::ring(reader, values, 0, 8)?.list(|entries| column(entries, 0, 8))?;
            let layout = Columns::AccountOrders;
            let inner = maps(reader, values, 32, layout, |reader, keys, orders| {
                Some((
                    column(keys, 0, 8),
                    Some(inner_account_values(reader, orders)?),
                ))
            })?;
            let payload = group([Some(set), Some(queue), Some(inner)]);
            Some((column(keys, 0, 20), Some(payload)))
        },
    )
}

pub(super) fn book_values(
    reader: &mut Reader<'_>,
    inputs: &BTreeMap<u64, &[u8]>,
    books: &[&[u8]],
) -> Option<ReductionNode> {
    let mut history_items = Vec::new();
    for b in books {
        history_items.extend(reader.vector(&b[128..152], 272)?.chunks_exact(272));
    }
    let history_payload = if history_items.is_empty() {
        None
    } else {
        Some(history_entries(reader, &history_items)?)
    };
    let sides = sides(reader, books)?;
    let pairs = Collection::dense(reader, books, 0, 24, 8, 8)?
        .map(|rows| Some((column(rows, 8, 8), column(rows, 16, 8))))?;
    let tables = dense_tables(reader, books)?;
    let history = group([history_payload, column(books, 144, 8)]);
    let counters = group([Some(history), column(books, 152, 8), column(books, 160, 8)]);
    let accounts = accounts(reader, inputs, books)?;
    Some(group([
        Some(sides),
        Some(pairs),
        Some(tables),
        Some(counters),
        column(books, 272, 8),
        Some(accounts),
        with_unit(column(books, 264, 8)),
        with_unit(column(books, 280, 8)),
    ]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let mut reader = Reader::new(inputs);
    let books = reader
        .vector(&image[0x3ad8..0x3af0], 288)?
        .chunks_exact(288)
        .collect::<Vec<_>>();
    let values = if books.is_empty() {
        None
    } else {
        Some(book_values(&mut reader, inputs, &books)?)
    };
    Some(ReductionRow {
        index: 2,
        value: group([values, Some(word_leaf(books.len() as u64))]),
    })
}
