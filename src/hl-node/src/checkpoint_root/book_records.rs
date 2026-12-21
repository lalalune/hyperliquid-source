//! The two record types inside a materialized order book: 272-byte history
//! records (0x59689e0) and 216-byte account values (0x59d7fe0). Both embed the
//! 184-byte order at 0x52071c0. See RE-009-i11359-compact-book-records.
use super::{
    Stream, group,
    signature_trackers::Reader,
    spot_books::{Child, Collection, column, optional_words, word},
    with_unit,
};
use node115_abci::abci_hash::ReductionNode;

const NICHE_NONE: u64 = 1 << 63;

fn dword(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn flag(value: u32) -> Option<bool> {
    (value <= 1).then_some(value == 1)
}

fn quantity(rows: &[&[u8]], at: usize) -> Child {
    with_unit(column(rows, at, 8))
}

fn tags(rows: &[&[u8]], tag: impl Fn(&[u8]) -> Option<u64>) -> Option<Child> {
    let mut stream = Stream::new();
    for b in rows {
        stream.word(tag(b)?);
    }
    Some(stream.finish())
}

// Absent payloads create no child at all, so `payload` never sees zero rows.
fn option<'a>(
    rows: &[&'a [u8]],
    present: impl Fn(&[u8]) -> Option<bool>,
    payload: impl FnOnce(&[&'a [u8]]) -> Option<ReductionNode>,
) -> Option<ReductionNode> {
    let mut some = Vec::new();
    for &b in rows {
        if present(b)? {
            some.push(b);
        }
    }
    let value = if some.is_empty() {
        None
    } else {
        Some(payload(&some)?)
    };
    Some(group([value, tags(rows, |b| present(b).map(u64::from))?]))
}

// Dword tag 2 selects `first`, whose payload starts at +8. The other values
// are the option tag of the `second` payload, which starts at +0.
fn either<'a, 'r>(
    reader: &mut Reader<'r>,
    rows: &[&'a [u8]],
    first: impl FnOnce(&mut Reader<'r>, &[&'a [u8]]) -> Option<ReductionNode>,
    second: impl FnOnce(&mut Reader<'r>, &[&'a [u8]]) -> Option<ReductionNode>,
) -> Option<ReductionNode> {
    let (a, b): (Vec<_>, Vec<_>) = rows.iter().copied().partition(|b| dword(b, 0) == 2);
    let a = a.into_iter().map(|b| &b[8..]).collect::<Vec<_>>();
    let a = if a.is_empty() {
        None
    } else {
        Some(first(reader, &a)?)
    };
    let b = if b.is_empty() {
        None
    } else {
        Some(second(reader, &b)?)
    };
    Some(group([
        a,
        b,
        tags(rows, |b| Some(u64::from(dword(b, 0) != 2)))?,
    ]))
}

/// 0x52071c0, nine children.
fn orders(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let words = Collection::vector(reader, rows, 0x30, 8)?.list(|v| column(v, 0, 8))?;
    // 0x44ea980: eleven variants, of which only 9 carries a qword.
    let kinds = {
        let nine = rows
            .iter()
            .copied()
            .filter(|b| word(b, 0x48) == 9)
            .collect::<Vec<_>>();
        group([
            column(&nine, 0x50, 8),
            tags(rows, |b| Some(word(b, 0x48)).filter(|&tag| tag <= 10))?,
        ])
    };
    let builder = option(
        rows,
        |b| (word(b, 0x58) <= NICHE_NONE).then_some(word(b, 0x58) != NICHE_NONE),
        |some| {
            let list = Collection::vector(reader, some, 0x58, 32)?
                .list(|v| Some(group([column(v, 8, 20), column(v, 0, 8)])))?;
            Some(group([
                column(some, 0x78, 20),
                column(some, 0x70, 8),
                Some(list),
            ]))
        },
    )?;
    Some(group([
        column(rows, 0x98, 8),
        Some(option(
            rows,
            |b| flag(dword(b, 0)),
            |some| quantity(some, 8),
        )?),
        column(rows, 0xa0, 1),
        Some(group([
            Some(words),
            Some(optional_words(rows, 0x10)?),
            Some(optional_words(rows, 0x20)?),
        ])),
        Some(kinds),
        Some(option(
            rows,
            |b| flag(b[0xa1].into()),
            |some| column(some, 0xa2, 16),
        )?),
        Some(builder),
        Some(group([tags(rows, |b| {
            flag(b[0xb2].into()).map(u64::from)
        })?])),
        quantity(rows, 0x90),
    ]))
}

/// 0x59689e0 over 272-byte rows.
pub(super) fn history(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    either(
        reader,
        rows,
        |_, rows| column(rows, 0, 8),
        // 0x5206e20, ten children.
        |reader, rows| {
            let order = rows.iter().map(|b| &b[0x20..0xd8]).collect::<Vec<_>>();
            Some(group([
                Some(optional_words(rows, 0)?),
                Some(optional_words(rows, 0x10)?),
                column(rows, 0x10c, 1),
                quantity(rows, 0xe0),
                quantity(rows, 0xe8),
                Some(option(
                    rows,
                    |b| flag(dword(b, 0xd8)),
                    |some| column(some, 0xdc, 4),
                )?),
                column(rows, 0xf8, 20),
                Some(option(
                    rows,
                    |b| (b[0x10d] <= 5).then_some(b[0x10d] != 5),
                    |some| Some(group([tags(some, |b| Some(b[0x10d].into()))?])),
                )?),
                Some(orders(reader, &order)?),
                column(rows, 0xf0, 8),
            ]))
        },
    )
}

/// 0x4d3f290: a quantity that is absent when zero.
fn nonzero(rows: &[&[u8]], at: usize) -> Option<ReductionNode> {
    option(rows, |b| Some(word(b, at) != 0), |some| quantity(some, at))
}

/// 0x59d7fe0 over 216-byte rows.
pub(super) fn account_orders(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    either(
        reader,
        rows,
        // 0x5aad4c0
        |reader, rows| {
            let last = group([
                column(rows, 0xc0, 1),
                quantity(rows, 0xb8),
                Some(group([tags(rows, |b| {
                    flag(b[0xc1].into()).map(u64::from)
                })?])),
            ]);
            Some(group([Some(orders(reader, rows)?), Some(last)]))
        },
        // 0x59dcd70. Its last child (0x5ab10b0) keeps tag 0 at child 0,
        // tag 1 at child 1 and the tags at child 2.
        |reader, rows| {
            let mut plain = Vec::new();
            let mut sized = Vec::new();
            for &b in rows {
                if flag(dword(b, 0xb8))? {
                    sized.push(b)
                } else {
                    plain.push(b)
                }
            }
            let last = group([
                column(&plain, 0xc0, 8),
                quantity(&sized, 0xc0),
                tags(rows, |b| Some(dword(b, 0xb8).into()))?,
            ]);
            Some(group([
                Some(nonzero(rows, 0xc8)?),
                Some(nonzero(rows, 0xd0)?),
                Some(orders(reader, rows)?),
                Some(last),
            ]))
        },
    )
}
