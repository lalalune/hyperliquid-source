//! Slot 8: the bridge2 field at +0xba0 (visitor 0x44e7090).
//! Five vote trackers share one template over distinct key and member
//! record layouts. Tree-backed maps dispatch through `Collection`; the
//! two uninhabited `NoVoter` member collections (`Members::Records` 0x37c6450
//! and `Members::Units` 0x37c9b00) reject non-empty trees matching #115's
//! unconditional `NoVoter` panic at 0x34affe0.
use super::{
    Stream, group,
    signature_trackers::{Collection, Reader},
    with_unit, word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use std::collections::BTreeMap;

type Child = Option<ReductionNode>;

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn tag(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn unit() -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&[]))
}

fn column(rows: &[&[u8]], at: usize, width: usize) -> Child {
    let mut out = Stream::new();
    for b in rows {
        out.append(&b[at..at + width]);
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
    let mut times = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        let present = b[at..at + 4] != [0; 4];
        if present {
            times.time(&b[at..at + 12]);
        }
        tags.word(u64::from(present));
    }
    group([times.finish(), tags.finish()])
}

fn table<'a>(
    reader: &mut Reader<'a>,
    rows: &[&[u8]],
    at: usize,
    layout: Collection,
    project: impl FnOnce(
        &mut Reader<'a>,
        &[&'a [u8]],
        &[&'a [u8]],
    ) -> Option<(ReductionNode, ReductionNode)>,
) -> Child {
    let mut keys_vec = Vec::new();
    let mut vals_vec = Vec::new();
    for row in rows {
        for (k, v) in layout.rows(reader, &row[at..at + 32])? {
            keys_vec.push(k);
            vals_vec.push(v);
        }
    }
    let (keys, values) = if keys_vec.is_empty() {
        (None, None)
    } else {
        let (keys, values) = project(reader, &keys_vec, &vals_vec)?;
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
    match kind {
        Members::Units => {
            // 0x3c6a700 decrements a remaining count. The record width is zero,
            // so no bytes are fetched from the pointer; tree arm 0x37c9b00 panics
            // on non-empty uninhabited `NoVoter`.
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
            Some(group([
                visited.then(unit),
                visited.then(unit),
                column(rows, at + 24, 8),
            ]))
        }
        Members::Records => {
            // Uninhabited `NoVoter` key: ring-only (tree arm 0x37c6450 panics on non-empty).
            let mut entries = Vec::new();
            for row in rows {
                entries.extend(reader.records(&row[at..at + 32], 72)?);
            }
            let (keys, values) = if entries.is_empty() {
                (None, None)
            } else {
                (
                    Some(unit()),
                    Some(group([
                        column(&entries, 0, 32),
                        column(&entries, 32, 32),
                        column(&entries, 64, 1),
                    ])),
                )
            };
            Some(group([keys, values, column(rows, at + 24, 8)]))
        }
        Members::Hashes => table(reader, rows, at, Collection::Hashes, |_, keys, _| {
            Some((column(keys, 0, 32)?, unit()))
        }),
        Members::Addresses => table(reader, rows, at, Collection::Addresses, |_, keys, _| {
            Some((column(keys, 0, 20)?, unit()))
        }),
        Members::KeyedRecords => table(reader, rows, at, Collection::Keyed, |_, keys, vals| {
            let values = group([
                column(vals, 0, 32),
                column(vals, 32, 32),
                column(vals, 64, 1),
            ]);
            Some((column(keys, 0, 32)?, values))
        }),
    }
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
    fn layout(self) -> (Collection, usize, usize) {
        // Outer collection layout, tag offset in value, inner map offset in value.
        match self {
            Self::First => (Collection::BridgeTrackerFirstOuter, 0, 40),
            Self::Second => (Collection::Keyed, 0, 40),
            Self::Third => (Collection::Keyed, 32, 0),
            Self::Fourth | Self::Fifth => (Collection::BridgeTrackerFourthOuter, 32, 0),
        }
    }
    fn outer_keys(self, keys: &[&[u8]]) -> Child {
        match self {
            Self::First => five_fields(keys, 0),
            Self::Second | Self::Third => Some(address_and_word(keys, 0)),
            Self::Fourth | Self::Fifth => column(keys, 0, 8),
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
        let (layout, left, right) = match self {
            Self::First => (Collection::Digests, Members::Hashes, Members::Addresses),
            Self::Second => (Collection::Digests, Members::KeyedRecords, Members::Records),
            Self::Third => (Collection::Digests, Members::Hashes, Members::Units),
            Self::Fourth => (Collection::Pairs, Members::KeyedRecords, Members::Records),
            Self::Fifth => (Collection::Pairs, Members::Hashes, Members::Units),
        };
        table(reader, rows, at, layout, |r, keys, vals| {
            let key = match self {
                Self::First | Self::Second => address_and_word(keys, 0),
                Self::Third => column(keys, 0, 32)?,
                Self::Fourth | Self::Fifth => unit(),
            };
            let a = members(r, vals, 0, left)?;
            let b = members(r, vals, 32, right)?;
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
        let (layout, marker, inner) = self.layout();
        let rows = table(reader, &[field], 24, layout, |r, keys, values| {
            let k = self.outer_keys(keys)?;
            let kind = self.variant(values, marker)?;
            let records = self.inner(r, values, inner)?;
            Some((k, group([Some(kind), Some(records)])))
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
    let entries = table(
        &mut reader,
        &[b],
        352,
        Collection::BridgeEntries,
        |_, keys, vals| {
            let values = group([column(vals, 20, 20), column(vals, 0, 8), clocks(vals, 8)]);
            Some((five_fields(keys, 0)?, values))
        },
    )?;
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
    let accounts = table(
        &mut reader,
        &[b],
        384,
        Collection::SpotOwners,
        |_, keys, vals| {
            let values = group([
                Some(optional_clocks(vals, 16)),
                column(vals, 0, 8),
                column(vals, 8, 8),
            ]);
            Some((column(keys, 0, 20)?, values))
        },
    )?;
    let times = table(
        &mut reader,
        &[b],
        416,
        Collection::BridgeTimes,
        |_, keys, vals| Some((address_and_word(keys, 0), clocks(vals, 0)?)),
    )?;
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
