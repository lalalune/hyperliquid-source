//! Perpetual DEX list at +0x3ac0 (slot 1). Book and spot-book
//! instances have different visitor addresses in #115. The shared
//! projections are checked separately in RE-009-i11359-compact-perp-dexs.
use super::{
    Stream, group, signature_trackers::Reader, spot_books::book_values, with_unit, word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::collections::{BTreeMap, BTreeSet};

type Child = Option<ReductionNode>;

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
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

fn vectors<'a>(
    reader: &mut Reader<'a>,
    rows: &[&[u8]],
    at: usize,
    width: usize,
    values: impl FnOnce(&mut Reader<'a>, &[&'a [u8]]) -> Child,
) -> Child {
    let mut entries = Vec::new();
    for b in rows {
        entries.extend(reader.vector(&b[at..at + 24], width)?.chunks_exact(width));
    }
    let payload = if entries.is_empty() {
        None
    } else {
        Some(values(reader, &entries)?)
    };
    Some(group([payload, column(rows, at + 16, 8)]))
}

fn map<'a>(
    reader: &mut Reader<'a>,
    rows: &[&[u8]],
    at: usize,
    width: usize,
    key_width: usize,
    values: impl FnOnce(&mut Reader<'a>, &[&'a [u8]]) -> Child,
) -> Child {
    let value_at = key_width.next_multiple_of(8);
    let mut keys = Stream::new();
    let mut entries = Vec::new();
    for b in rows {
        let mut seen = BTreeSet::new();
        for row in reader.records(&b[at..at + 32], width)? {
            if !seen.insert(&row[..key_width]) {
                return None;
            }
            keys.append(&row[..key_width]);
            entries.push(&row[value_at..]);
        }
    }
    let payload = if entries.is_empty() {
        None
    } else {
        Some(values(reader, &entries)?)
    };
    Some(group([keys.finish(), payload, column(rows, at + 24, 8)]))
}

fn dense(reader: &mut Reader<'_>, rows: &[&[u8]], at: usize, unit: bool) -> Child {
    let mut keys = Stream::new();
    let mut data = Stream::new();
    for b in rows {
        let field = &b[at..at + 72];
        if field[16..24] != field[48..56] {
            return None;
        }
        let mut seen = BTreeSet::new();
        for row in reader.vector(field, 24)?.chunks_exact(24) {
            if !seen.insert(&row[8..16]) {
                return None;
            }
            keys.append(&row[8..16]);
            data.append(&row[16..24]);
        }
    }
    let values = if unit {
        with_unit(data.finish())
    } else {
        data.finish()
    };
    Some(group([keys.finish(), values, column(rows, at + 48, 8)]))
}

fn set(rows: &[&[u8]], inputs: &BTreeMap<u64, &[u8]>) -> Child {
    let mut members = Stream::new();
    let mut seen = BTreeSet::new();
    for b in rows {
        let count = usize::try_from(word(b, 352)).ok()?;
        if count == 0 {
            continue;
        }
        let id = word(b, 336);
        if id == 0 || !seen.insert(id) || word(b, 344) != 0 || count > 11 {
            return None;
        }
        let node = inputs.get(&id)?.get(..0x68)?;
        if word(node, 0) != 0 || node[0x62..0x64] != (count as u16).to_le_bytes() {
            return None;
        }
        let mut keys = BTreeSet::new();
        for key in node[8..8 + 8 * count].chunks_exact(8) {
            if !keys.insert(key) {
                return None;
            }
            members.append(key);
        }
    }
    Some(group([members.finish(), column(rows, 352, 8)]))
}

fn parameters(reader: &mut Reader<'_>, inputs: &BTreeMap<u64, &[u8]>, rows: &[&[u8]]) -> Child {
    let series = map(reader, rows, 288, 32, 8, |r, lists| {
        vectors(r, lists, 0, 8, |_, values| column(values, 0, 8))
    })?;
    Some(group([
        Some(series),
        Some(dense(reader, rows, 0, true)?),
        column(rows, 320, 8),
        with_unit(column(rows, 328, 8)),
        Some(set(rows, inputs)?),
        column(rows, 360, 1),
        Some(dense(reader, rows, 72, false)?),
        Some(dense(reader, rows, 144, false)?),
        Some(dense(reader, rows, 216, false)?),
    ]))
}

// A common 40-byte record occurs at different offsets in each inner map.
// Bytes 32 and 33 are raw, but +34 becomes a nested qword. At +24 a
// zero qword denotes absence, not a zero quantity with a unit child.
fn details(rows: &[&[u8]], at: usize) -> Child {
    let mut kind = Stream::new();
    let mut tags = Stream::new();
    let mut amounts = Stream::new();
    for b in rows {
        let value = word(b, at + 24);
        let tag = b[at + 34];
        if tag > 1 {
            return None;
        }
        kind.word(u64::from(tag));
        tags.word(u64::from(value != 0));
        if value != 0 {
            amounts.word(value);
        }
    }
    let amount = group([with_unit(amounts.finish()), tags.finish()]);
    Some(group([
        column(rows, at + 32, 1),
        column(rows, at + 33, 1),
        column(rows, at, 8),
        Some(group([kind.finish()])),
        with_unit(column(rows, at + 8, 8)),
        column(rows, at + 16, 8),
        Some(amount),
    ]))
}

fn positions(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Child {
    let list = vectors(reader, rows, 0, 40, |_, items| {
        Some(group([
            clocks(items, 8),
            column(items, 20, 20),
            column(items, 0, 8),
        ]))
    })?;
    let left = map(reader, rows, 24, 56, 20, |r, outer| {
        map(r, outer, 0, 112, 8, |_, items| {
            Some(group([
                column(items, 84, 20),
                Some(details(items, 0)?),
                column(items, 40, 8),
                clocks(items, 72),
                with_unit(column(items, 48, 8)),
                with_unit(column(items, 56, 8)),
                column(items, 64, 8),
            ]))
        })
    })?;
    let right = map(reader, rows, 56, 56, 20, |r, outer| {
        map(r, outer, 0, 96, 8, |_, items| {
            let pair = group([column(items, 8, 1), with_unit(column(items, 0, 8))]);
            Some(group([
                column(items, 64, 20),
                Some(pair),
                Some(details(items, 16)?),
                column(items, 56, 8),
            ]))
        })
    })?;
    Some(group([Some(list), Some(left), Some(right)]))
}

fn text(reader: &mut Reader<'_>, field: &[u8], out: &mut Stream) -> Option<()> {
    let bytes = reader.vector(field, 1)?;
    std::str::from_utf8(bytes).ok()?;
    out.word(bytes.len() as u64);
    out.append(bytes);
    Some(())
}

fn descriptions(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Child {
    let mut first = Stream::new();
    let mut second = Stream::new();
    let mut extra = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        text(reader, b, &mut first)?;
        text(reader, &b[24..], &mut second)?;
        if word(b, 72) == 1 << 63 {
            tags.word(0);
        } else {
            text(reader, &b[72..], &mut extra)?;
            tags.word(1);
        }
    }
    let others = vectors(reader, rows, 48, 24, |r, items| {
        let mut names = Stream::new();
        for b in items {
            text(r, b, &mut names)?;
        }
        names.finish()
    })?;
    let option = group([extra.finish(), tags.finish()]);
    Some(group([
        clocks(rows, 96),
        first.finish(),
        second.finish(),
        Some(option),
        Some(others),
    ]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let mut reader = Reader::new(inputs);
    let dexes = reader
        .vector(&image[0x3ac0..0x3ad8], 512)?
        .chunks_exact(512)
        .collect::<Vec<_>>();
    let payload = if dexes.is_empty() {
        None
    } else {
        let books = vectors(&mut reader, &dexes, 0, 288, |r, b| {
            book_values(r, inputs, b)
        })?;
        let fields = dexes.iter().map(|b| &b[24..392]).collect::<Vec<_>>();
        let params = parameters(&mut reader, inputs, &fields)?;
        let fields = dexes.iter().map(|b| &b[392..480]).collect::<Vec<_>>();
        let collection = positions(&mut reader, &fields)?;
        let names = map(&mut reader, &dexes, 480, 120, 8, descriptions)?;
        Some(group([
            Some(books),
            Some(params),
            Some(collection),
            Some(names),
        ]))
    };
    Some(ReductionRow {
        index: 1,
        value: group([payload, Some(word_leaf(dexes.len() as u64))]),
    })
}
