//! Slot 8, 0x44e7090. The five tracker headers have distinct nested
//! visitors. A zero-child branch in four headers is preserved separately
//! from a visited unit leaf and from a field with no visits.
use super::{Stream, group, signature_trackers::Reader, with_unit, word_leaf};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use std::collections::BTreeMap;

type Child = Option<ReductionNode>;

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn tag(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn column(rows: &[&[u8]], at: usize, n: usize) -> Child {
    let mut out = Stream::new();
    for b in rows {
        out.append(&b[at..at + n]);
    }
    out.finish()
}
fn clocks(rows: &[&[u8]], at: usize) -> Child {
    let mut out = Stream::new();
    for b in rows {
        out.time(&b[at..at + 12]);
    }
    out.finish()
}
fn optional_clocks(rows: &[&[u8]], at: usize) -> ReductionNode {
    let mut out = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        let present = tag(b, at) != 0;
        if present {
            out.time(&b[at..at + 12]);
        }
        tags.word(u64::from(present));
    }
    group([out.finish(), tags.finish()])
}
fn unit() -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&[]))
}

fn table<'a>(
    reader: &mut Reader<'a>,
    rows: &[&[u8]],
    at: usize,
    width: usize,
    project: impl FnOnce(&mut Reader<'a>, &[&'a [u8]]) -> Option<(ReductionNode, ReductionNode)>,
) -> Child {
    let mut entries = Vec::new();
    for row in rows {
        entries.extend(reader.records(&row[at..at + 32], width)?);
    }
    let (keys, values) = if entries.is_empty() {
        (None, None)
    } else {
        let (keys, values) = project(reader, &entries)?;
        (Some(keys), Some(values))
    };
    Some(group([keys, values, column(rows, at + 24, 8)]))
}

fn address_and_word(rows: &[&[u8]], at: usize) -> ReductionNode {
    group([column(rows, at + 8, 20), column(rows, at, 8)])
}

fn five_fields(rows: &[&[u8]], at: usize) -> Child {
    let mut tags = Stream::new();
    for b in rows {
        let value = b[at + 56];
        if value >= 6 {
            return None;
        }
        tags.word(u64::from(value));
    }
    Some(group([
        column(rows, at, 8),
        column(rows, at + 8, 8),
        Some(group([tags.finish()])),
        column(rows, at + 16, 8),
        column(rows, at + 24, 32),
    ]))
}

#[derive(Clone, Copy)]
enum Members {
    Hashes,
    Addresses,
    KeyedRecords,
    Records,
    Units,
}

fn members(reader: &mut Reader<'_>, rows: &[&[u8]], at: usize, kind: Members) -> Child {
    let width = match kind {
        Members::Hashes => 32,
        Members::Addresses => 20,
        Members::KeyedRecords => 104,
        Members::Records => 72,
        Members::Units => {
            // 0x3c6a700 decrements a remaining count. The record
            // width is zero, so no bytes are fetched from the pointer.
            let mut visited = false;
            for b in rows {
                let n = word(b, at + 24);
                if n != 0 {
                    if word(b, at) == 1 << 63 || word(b, at + 8) == 0 || n > i64::MAX as u64 / 16 {
                        return None;
                    }
                    visited = true;
                }
            }
            return Some(group([
                visited.then(unit),
                visited.then(unit),
                column(rows, at + 24, 8),
            ]));
        }
    };
    table(reader, rows, at, width, |_, items| {
        let start = if matches!(kind, Members::KeyedRecords) {
            32
        } else {
            0
        };
        let keys = match kind {
            Members::Records => unit(),
            Members::Addresses => column(items, 0, 20)?,
            _ => column(items, 0, 32)?,
        };
        let values = if matches!(kind, Members::KeyedRecords | Members::Records) {
            group([
                column(items, start, 32),
                column(items, start + 32, 32),
                column(items, start + 64, 1),
            ])
        } else {
            unit()
        };
        Some((keys, values))
    })
}

#[derive(Clone, Copy)]
enum Tracker {
    First,
    Second,
    Third,
    Fourth,
    Fifth,
}

impl Tracker {
    fn header(self) -> usize {
        match self {
            Self::First => 24,
            Self::Second => 128,
            Self::Third => 184,
            Self::Fourth => 240,
            Self::Fifth => 296,
        }
    }
    fn layout(self) -> (usize, usize, usize, usize) {
        // Outer stride, value offset, tag offset in value, inner map offset in value.
        match self {
            Self::First => (136, 64, 0, 40),
            Self::Second => (104, 32, 0, 40),
            Self::Third => (104, 32, 32, 0),
            Self::Fourth | Self::Fifth => (48, 8, 32, 0),
        }
    }
    fn outer_keys(self, rows: &[&[u8]]) -> Child {
        match self {
            Self::First => five_fields(rows, 0),
            Self::Second | Self::Third => Some(address_and_word(rows, 0)),
            Self::Fourth | Self::Fifth => column(rows, 0, 8),
        }
    }
    fn variant(self, rows: &[&[u8]], at: usize) -> Child {
        let mut payload = Vec::new();
        let mut tags = Stream::new();
        for row in rows {
            let marker = match self {
                Self::First | Self::Second => tag(row, at),
                _ => u32::from(row[at]),
            };
            if marker > 1 {
                return None;
            }
            if marker == 0 {
                payload.push(*row);
            }
            tags.word(u64::from(marker));
        }
        let first = if payload.is_empty() {
            None
        } else {
            Some(match self {
                Self::First | Self::Second => address_and_word(&payload, at + 8),
                Self::Third => column(&payload, at + 1, 32)?,
                Self::Fourth | Self::Fifth => unit(),
            })
        };
        Some(group([first, tags.finish()]))
    }
    fn inner(self, reader: &mut Reader<'_>, rows: &[&[u8]], at: usize) -> Child {
        let (offset, left, right) = match self {
            Self::First => (32, Members::Hashes, Members::Addresses),
            Self::Second => (32, Members::KeyedRecords, Members::Records),
            Self::Third => (32, Members::Hashes, Members::Units),
            Self::Fourth => (0, Members::KeyedRecords, Members::Records),
            Self::Fifth => (0, Members::Hashes, Members::Units),
        };
        table(reader, rows, at, offset + 64, |r, items| {
            let key = match self {
                Self::First | Self::Second => address_and_word(items, 0),
                Self::Third => column(items, 0, 32)?,
                Self::Fourth | Self::Fifth => unit(),
            };
            let a = members(r, items, offset, left)?;
            let b = members(r, items, offset + 32, right)?;
            Some((key, group([Some(a), Some(b)])))
        })
    }
    fn read(self, reader: &mut Reader<'_>, b: &[u8]) -> Child {
        let field = &b[self.header()..];
        let name = reader.vector(field, 1)?;
        std::str::from_utf8(name).ok()?;
        let mut text = Stream::new();
        text.word(name.len() as u64);
        text.append(name);
        let header = if matches!(self, Self::First) {
            group([
                Some(word_leaf(word(field, 56))),
                Some(word_leaf(word(field, 64))),
                Some(unit()),
            ])
        } else {
            ReductionNode::Nested(Vec::new())
        };
        let (stride, offset, marker, inner) = self.layout();
        let rows = table(reader, &[field], 24, stride, |r, entries| {
            let keys = self.outer_keys(entries)?;
            let values = entries.iter().map(|e| &e[offset..]).collect::<Vec<_>>();
            let kind = self.variant(&values, marker)?;
            let records = self.inner(r, &values, inner)?;
            Some((keys, group([Some(kind), Some(records)])))
        })?;
        Some(group([text.finish(), Some(header), Some(rows)]))
    }
}

fn option_pair(b: &[u8]) -> Child {
    match tag(b, 0) {
        0 => Some(group([None, None, Some(word_leaf(0))])),
        1 => Some(group([
            with_unit(Some(word_leaf(word(b, 8)))),
            with_unit(Some(word_leaf(word(b, 16)))),
            Some(word_leaf(1)),
        ])),
        _ => None,
    }
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let b = &image[0xba0..0xd88];
    let mut reader = Reader::new(inputs);
    let first = Tracker::First.read(&mut reader, b)?;
    let entries = table(&mut reader, &[b], 352, 104, |_, rows| {
        let values = group([column(rows, 84, 20), column(rows, 64, 8), clocks(rows, 72)]);
        Some((five_fields(rows, 0)?, values))
    })?;
    let records = reader.records(&b[96..128], 80)?;
    let items = if records.is_empty() {
        None
    } else {
        Some(group([
            clocks(&records, 0),
            Some(five_fields(&records, 16)?),
        ]))
    };
    let queue = group([items, Some(word_leaf(records.len() as u64))]);
    let accounts = table(&mut reader, &[b], 384, 56, |_, rows| {
        let values = group([
            Some(optional_clocks(rows, 40)),
            column(rows, 24, 8),
            column(rows, 32, 8),
        ]);
        Some((column(rows, 0, 20)?, values))
    })?;
    let times = table(&mut reader, &[b], 416, 48, |_, rows| {
        Some((address_and_word(rows, 0), clocks(rows, 32)?))
    })?;
    Some(ReductionRow {
        index: 8,
        value: group([
            Some(first),
            Some(entries),
            Some(queue),
            Some(word_leaf(word(b, 448))),
            Some(accounts),
            Some(optional_clocks(&[b], 472)),
            Some(Tracker::Second.read(&mut reader, b)?),
            Some(Tracker::Third.read(&mut reader, b)?),
            Some(times),
            Some(Tracker::Fourth.read(&mut reader, b)?),
            Some(Tracker::Fifth.read(&mut reader, b)?),
            with_unit(Some(word_leaf(word(b, 456)))),
            Some(word_leaf(word(b, 464))),
            column(&[b], 484, 1),
            Some(option_pair(b)?),
        ]),
    })
}
