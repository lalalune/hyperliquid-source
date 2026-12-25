//! 0x3d1da80 is reached directly in 12, inside each 80-byte
//! vector element in 2, or as the vector element in 14.
use super::{Reader, ReductionNode, Stream, columns, group, ordinal, word};

fn prefix(rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut words = Stream::new();
    let mut wide = Stream::new();
    let mut tags = Stream::new();
    for row in rows {
        match row[0] {
            0 => words.append(&row[8..16]),
            1 => wide.append(&row[1..17]),
            _ => return None,
        }
        tags.word(u64::from(row[0]));
    }
    Some(group([words.finish(), wide.finish(), tags.finish()]))
}

fn item(rows: &[&[u8]]) -> Option<ReductionNode> {
    let [id, first, word, second, flag] =
        columns(rows, [(32, 4), (53, 1), (16, 8), (24, 8), (54, 1)]);
    let mut units = Vec::new();
    let mut detail = Vec::new();
    let mut choices = Stream::new();
    let mut wide = Stream::new();
    let mut present = Stream::new();
    for &row in rows {
        match row[9] {
            2 => {
                choices.word(0);
                units.push(row);
            }
            0 | 1 => {
                choices.word(1);
                detail.push(row);
            }
            _ => return None,
        }
        match row[36] {
            0 => {}
            1 => wide.append(&row[37..53]),
            _ => return None,
        }
        present.word(u64::from(row[36]));
    }
    let left = if units.is_empty() {
        None
    } else {
        Some(ordinal(&units, 0, 5)?)
    };
    let right = if detail.is_empty() {
        None
    } else {
        let [byte, word] = columns(&detail, [(8, 1), (0, 8)]);
        Some(group([byte, word, Some(ordinal(&detail, 9, 2)?)]))
    };
    let choice = group([left, right, choices.finish()]);
    let option = group([wide.finish(), present.finish()]);
    Some(group([
        id,
        first,
        word,
        second,
        flag,
        Some(choice),
        Some(option),
    ]))
}

fn prefixed(rows: &[&[u8]]) -> Option<[Option<ReductionNode>; 2]> {
    let bodies: Vec<_> = rows.iter().map(|r| &r[24..80]).collect();
    Some([Some(prefix(rows)?), Some(item(&bodies)?)])
}

// At +24 in action 14, the vector capacity doubles as the option
// discriminant. Each present record also appends an address and a word.
fn attachments(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut records = Vec::new();
    let mut entries = Vec::new();
    let mut counts = Stream::new();
    let mut present = Stream::new();
    for &row in rows {
        let header = &row[24..48];
        let some = word(header, 0) != 1 << 63;
        present.word(u64::from(some));
        if some {
            records.push(row);
            entries.extend(reader.vector(header, 32)?.chunks_exact(32));
            counts.append(&header[16..24]);
        }
    }
    let values = (!entries.is_empty()).then(|| group(columns(&entries, [(8, 20), (0, 8)])));
    let list = counts.finish().map(|n| group([values, Some(n)]));
    let [address, word] = columns(&records, [(56, 20), (48, 8)]);
    let optional = list.map(|v| group([address, word, Some(v)]));
    Some(group([optional, present.finish()]))
}

pub(super) fn payload(
    reader: &mut Reader<'_>,
    rows: &[&[u8]],
    variant: u64,
) -> Option<ReductionNode> {
    if variant == 12 {
        let [flag] = columns(rows, [(80, 1)]);
        let [head, body] = prefixed(rows)?;
        return Some(group([head, body, flag]));
    }
    let width = if variant == 2 { 80 } else { 56 };
    let mut items = Vec::new();
    let mut counts = Stream::new();
    for row in rows {
        items.extend(reader.vector(row, width)?.chunks_exact(width));
        counts.append(&row[16..24]);
    }
    let values = if items.is_empty() {
        None
    } else if variant == 2 {
        Some(group(prefixed(&items)?))
    } else {
        Some(item(&items)?)
    };
    let list = group([values, counts.finish()]);
    if variant == 2 {
        let [flag] = columns(rows, [(24, 1)]);
        return Some(group([Some(list), flag]));
    }
    let mut data = Stream::new();
    let mut tags = Stream::new();
    for row in rows {
        let tag = u32::from_le_bytes(row[80..84].try_into().ok()?);
        match tag {
            0..=2 => {}
            3 => data.append(&row[84..88]),
            _ => return None,
        }
        tags.word(u64::from(tag));
    }
    let tag = group([data.finish(), tags.finish()]);
    Some(group([
        Some(list),
        Some(tag),
        Some(attachments(reader, rows)?),
    ]))
}
