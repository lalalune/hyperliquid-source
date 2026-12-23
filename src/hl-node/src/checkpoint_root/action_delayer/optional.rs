//! Nested buffer visitors. The outer records, present options and
//! elements of pair lists each have a distinct visit count.
use super::{PFieldKind, Reader, ReductionNode, Stream, columns, group, lists, word};
use PFieldKind::{Bytes, MapBytes, OptionBytes};

const HIGH: u64 = 1 << 63;

// A one-field list gives the exact projection of a field on its own.
// No visits means no child, including for nested maps and options.
pub(super) fn column(
    reader: &mut Reader<'_>,
    rows: &[&[u8]],
    at: usize,
    kind: PFieldKind,
) -> Option<Option<ReductionNode>> {
    if rows.is_empty() {
        return Some(None);
    }
    let ReductionNode::Nested(mut fields) = lists(reader, rows, [(at, kind)])? else {
        return None;
    };
    Some(Some(fields.pop()?.value))
}

fn pairs(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut values = Vec::new();
    let mut lengths = Stream::new();
    let mut twos = Stream::new();
    for row in rows {
        for pair in reader.vector(row, 48)?.chunks_exact(48) {
            values.extend(pair.chunks_exact(24));
            twos.word(2);
        }
        lengths.append(&row[16..24]);
    }
    let items =
        column(reader, &values, 0, OptionBytes)?.map(|data| group([Some(data), twos.finish()]));
    Some(group([items, lengths.finish()]))
}

fn nested(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut outer = Stream::new();
    let mut inner = Stream::new();
    let mut present = Vec::new();
    let mut records = Vec::new();
    for &row in rows {
        let raw = word(row, 0);
        outer.word(u64::from(raw != HIGH + 1));
        if raw != HIGH + 1 {
            present.push(row);
            inner.word(u64::from(raw != HIGH));
            if raw != HIGH {
                records.push(row);
            }
        }
    }
    let text = column(reader, &records, 0, Bytes)?;
    let [flags] = columns(&records, [(24, 1)]);
    let data = text.map(|value| group([Some(value), flags]));
    let first = inner.finish().map(|tags| group([data, Some(tags)]));
    let second = column(reader, &present, 32, OptionBytes)?;
    let record = first.map(|v| group([Some(v), second]));
    let option = group([record, outer.finish()]);
    let fields = group(columns(
        rows,
        [(72, 4), (76, 1), (56, 8), (77, 1), (64, 8), (78, 1)],
    ));
    Some(group([Some(fields), Some(option)]))
}

// 0x3b6a5b0 maps ordinary capacities to 3. Three high-word sentinels
// instead expose a separate buffer header at offset 8.
fn choice(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut parts: [Vec<&[u8]>; 4] = Default::default();
    let mut tags = Stream::new();
    for &row in rows {
        let raw = word(row, 0);
        let index = if raw < HIGH { 3 } else { raw - HIGH };
        if raw >= HIGH + 3 {
            return None;
        }
        parts[index as usize].push(row);
        tags.word(index);
    }
    let mut children = Vec::new();
    for (i, part) in parts[..3].iter().enumerate() {
        let [word] = columns(part, [(32, 8)]);
        children.push(word);
        children.push(column(
            reader,
            part,
            8,
            if i == 0 { Bytes } else { OptionBytes },
        )?);
    }
    children.extend(columns(&parts[3], [(24, 8), (32, 8)]));
    children.push(column(reader, &parts[3], 0, Bytes)?);
    children.push(tags.finish());
    Some(group(children))
}

fn pair_choice(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut parts: [Vec<&[u8]>; 2] = Default::default();
    let mut tags = Stream::new();
    for &row in rows {
        let index = u32::from_le_bytes(row[..4].try_into().ok()?);
        parts.get_mut(index as usize)?.push(row);
        tags.word(u64::from(index));
    }
    Some(group([
        column(reader, &parts[0], 8, Bytes)?,
        column(reader, &parts[1], 8, Bytes)?,
        tags.finish(),
    ]))
}

pub(super) fn payload(
    reader: &mut Reader<'_>,
    rows: &[&[u8]],
    variant: u64,
) -> Option<ReductionNode> {
    let node = match variant {
        24 => group([
            column(reader, rows, 0, MapBytes)?,
            column(reader, rows, 32, MapBytes)?,
            Some(lists(reader, rows, [(64, OptionBytes), (88, OptionBytes)])?),
        ]),
        25 => group([
            Some(pairs(reader, rows)?),
            column(reader, rows, 24, MapBytes)?,
            column(reader, rows, 56, OptionBytes)?,
            column(reader, rows, 80, OptionBytes)?,
        ]),
        36 => nested(reader, rows)?,
        79 => choice(reader, rows)?,
        89 => {
            let [word, first, second] = columns(rows, [(80, 4), (84, 1), (85, 1)]);
            group([
                word,
                first,
                column(reader, rows, 32, Bytes)?,
                second,
                Some(pair_choice(reader, rows)?),
                column(reader, rows, 56, OptionBytes)?,
            ])
        }
        _ => return None,
    };
    Some(node)
}
