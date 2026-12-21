//! Slot 2: materialized 288-byte spot book records. See
//! RE-009-i11359-compact-spot-books, and `book_records` for the two nested
//! record types.
use super::{Stream, book_records, group, signature_trackers::Reader, with_unit, word_leaf};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

pub(super) type Child = Option<ReductionNode>;

pub(super) fn column(rows: &[&[u8]], at: usize, width: usize) -> Child {
    let mut stream = Stream::new();
    for b in rows {
        stream.append(&b[at..at + width]);
    }
    stream.finish()
}

// Each visitor merges the same column across all parent rows and
// retains one count for every parent, including the empty ones.
pub(super) struct Collection<'a> {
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
    pub(super) fn vector(
        reader: &mut Reader<'a>,
        rows: &[&[u8]],
        at: usize,
        width: usize,
    ) -> Option<Self> {
        let mut result = Self {
            items: Vec::new(),
            counts: Stream::new(),
        };
        for b in rows {
            let field = &b[at..at + 24];
            result.counts.append(&field[16..24]);
            result
                .items
                .extend(reader.vector(field, width)?.chunks_exact(width));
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

    pub(super) fn list(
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

pub(super) fn optional_words(rows: &[&[u8]], at: usize) -> Option<ReductionNode> {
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

fn pair(rows: &[&[u8]]) -> ReductionNode {
    group([column(rows, 8, 4), column(rows, 0, 8)])
}

fn levels(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let map = Collection::ring(reader, rows, 80, 24)?
        .map(|items| Some((Some(pair(items)), column(items, 16, 8))))?;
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
    let map = Collection::ring(reader, &fields, 0, 136)?.map(|items| {
        let values = items.iter().map(|b| &b[8..]).collect::<Vec<_>>();
        Some((column(items, 0, 8), Some(levels(reader, &values)?)))
    })?;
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

// Only a single leaf is admitted. A positive height requires the full
// parent and edge traversal before it could contribute to the report.
fn set_leaves(rows: &[&[u8]], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionNode> {
    let mut seen = BTreeSet::new();
    let mut members = Stream::new();
    for b in rows {
        let n = usize::try_from(word(b, 80)).ok()?;
        if n == 0 {
            continue;
        }
        let id = word(b, 64);
        if n > 11 || word(b, 72) != 0 || id == 0 || !seen.insert(id) {
            return None;
        }
        let node = inputs.get(&id)?.get(..0x68)?;
        if word(node, 0) != 0 || node[0x62..0x64] != (n as u16).to_le_bytes() {
            return None;
        }
        let mut distinct = BTreeSet::new();
        for key in node[8..8 + n * 8].chunks_exact(8) {
            if !distinct.insert(key) {
                return None;
            }
            members.append(key);
        }
    }
    Some(group([members.finish(), column(rows, 80, 8)]))
}

fn accounts(
    reader: &mut Reader<'_>,
    inputs: &BTreeMap<u64, &[u8]>,
    rows: &[&[u8]],
) -> Option<ReductionNode> {
    Collection::ring(reader, rows, 232, 112)?.map(|items| {
        let values = items.iter().map(|b| &b[24..]).collect::<Vec<_>>();
        let set = set_leaves(&values, inputs)?;
        let queue =
            Collection::ring(reader, &values, 0, 8)?.list(|entries| column(entries, 0, 8))?;
        let inner = Collection::ring(reader, &values, 32, 224)?.map(|rows| {
            let orders = rows.iter().map(|b| &b[8..]).collect::<Vec<_>>();
            Some((
                column(rows, 0, 8),
                Some(book_records::account_orders(reader, &orders)?),
            ))
        })?;
        let payload = group([Some(set), Some(queue), Some(inner)]);
        Some((column(items, 0, 20), Some(payload)))
    })
}

pub(super) fn book_values(
    reader: &mut Reader<'_>,
    inputs: &BTreeMap<u64, &[u8]>,
    books: &[&[u8]],
) -> Option<ReductionNode> {
    let sides = sides(reader, books)?;
    let pairs = Collection::dense(reader, books, 0, 24, 8, 8)?
        .map(|rows| Some((column(rows, 8, 8), column(rows, 16, 8))))?;
    let tables = dense_tables(reader, books)?;
    let history = Collection::vector(reader, books, 128, 272)?
        .list(|rows| book_records::history(reader, rows))?;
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
