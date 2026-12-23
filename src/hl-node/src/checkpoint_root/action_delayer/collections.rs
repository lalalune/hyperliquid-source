//! Delayed-action vectors, record maps and untagged sets.
use super::{
    BTreeSet, Collection, Reader, ReductionNode, Stream, columns, group, signatures, word,
};

fn records(reader: &mut Reader<'_>, rows: &[&[u8]], short: bool) -> Option<ReductionNode> {
    let (width, first) = if short { (16, 8) } else { (20, 16) };
    let mut records = Vec::new();
    let mut counts = Stream::new();
    for row in rows {
        records.extend(reader.vector(row, width)?.chunks_exact(width));
        counts.append(&row[16..24]);
    }
    let items = (!records.is_empty()).then(|| group(columns(&records, [(first, 4), (0, first)])));
    let [byte] = columns(rows, [(24, 1)]);
    Some(group([Some(group([items, counts.finish()])), byte]))
}

fn set_column(
    reader: &mut Reader<'_>,
    fields: &[&[u8]],
    kind: Collection,
) -> Option<ReductionNode> {
    let mut keys = Stream::new();
    let mut counts = Stream::new();
    for field in fields {
        let mut seen = BTreeSet::new();
        for (k, _) in kind.rows(reader, field)? {
            if !seen.insert(k) {
                return None;
            }
            keys.append(k);
        }
        counts.append(&field[16..24]);
    }
    Some(group([keys.finish(), counts.finish()]))
}

fn maps(
    reader: &mut Reader<'_>,
    fields: &[&[u8]],
    signature_values: bool,
) -> Option<ReductionNode> {
    // 0x37c5530 has the same split columns as 0x51373b0.
    let layout = if signature_values {
        Collection::Keyed
    } else {
        Collection::AddressDwords
    };
    let mut keys = Stream::new();
    let mut counts = Stream::new();
    let mut values = Vec::new();
    for field in fields {
        let mut seen = BTreeSet::new();
        for (k, v) in layout.rows(reader, field)? {
            if !seen.insert(k) {
                return None;
            }
            keys.append(k);
            values.push(v);
        }
        counts.append(&field[24..32]);
    }
    let items = if values.is_empty() {
        None
    } else if signature_values {
        Some(signatures(&values, 0))
    } else {
        Some(set_column(reader, &values, Collection::Dwords)?)
    };
    Some(group([keys.finish(), items, counts.finish()]))
}

// The sparse runner for index 10 has an optional address map at
// child 0, a dword at child 1, and a word stream at child 2.
fn alternatives(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut tags = Stream::new();
    let mut words = Stream::new();
    let mut present = Stream::new();
    let mut fields = Vec::new();
    for row in rows {
        let raw = word(row, 0);
        if raw == (1 << 63) + 2 {
            words.append(&row[8..12]);
            tags.word(1);
        } else {
            tags.word(0);
            let some = raw != (1 << 63) + 1;
            present.word(u64::from(some));
            if some {
                fields.push(*row);
            }
        }
    }
    let data = if fields.is_empty() {
        None
    } else {
        Some(maps(reader, &fields, false)?)
    };
    let optional = present
        .finish()
        .map(|discriminants| group([data, Some(discriminants)]));
    let choice = group([optional, words.finish(), tags.finish()]);
    let [a, b] = columns(rows, [(32, 20), (52, 20)]);
    Some(group([a, b, Some(choice)]))
}

pub(super) fn payload(
    reader: &mut Reader<'_>,
    rows: &[&[u8]],
    variant: u64,
) -> Option<ReductionNode> {
    match variant {
        3 | 4 => records(reader, rows, variant == 3),
        9 => {
            let [a, b] = columns(rows, [(32, 8), (40, 8)]);
            Some(group([Some(maps(reader, rows, true)?), a, b]))
        }
        10 => alternatives(reader, rows),
        13 => {
            let addresses = set_column(reader, rows, Collection::ActionAddresses)?;
            let fields = rows.iter().map(|row| &row[24..48]).collect::<Vec<_>>();
            let words = set_column(reader, &fields, Collection::Dwords)?;
            Some(group([Some(addresses), Some(words)]))
        }
        _ => None,
    }
}
