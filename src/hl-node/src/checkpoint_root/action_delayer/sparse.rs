//! A sparse visitor assigns each arm its own range of child indices.
//! The final column holds one logical tag per input in encounter order.
use super::{
    BTreeMap, PFieldKind, Reader, ReductionNode, ReductionRow, Stream, columns, group, lists,
    optional::column, word,
};

const HIGH: u64 = 1 << 63;

pub(super) fn sparse(
    rows: &[&[u8]],
    starts: &[usize],
    classify: impl Fn(&[u8]) -> Option<usize>,
    mut visit: impl FnMut(usize, &[&[u8]]) -> Option<ReductionNode>,
) -> Option<ReductionNode> {
    let mut arms = BTreeMap::<usize, Vec<&[u8]>>::new();
    let mut tags = Stream::new();
    for &raw in rows {
        let tag = classify(raw)?;
        if tag >= starts.len() - 1 {
            return None;
        }
        arms.entry(tag).or_default().push(raw);
        tags.word(tag as u64);
    }
    let mut children = Vec::new();
    for (tag, records) in arms {
        let ReductionNode::Nested(fields) = visit(tag, &records)? else {
            return None;
        };
        let start = starts[tag];
        if fields.len() != starts[tag + 1] - start {
            return None;
        }
        children.extend(fields.into_iter().map(|mut row| {
            row.index += start as u64;
            row
        }));
    }
    children.push(ReductionRow {
        index: *starts.last()? as u64,
        value: tags.finish()?,
    });
    Some(ReductionNode::Nested(children))
}

pub(super) fn vector(
    reader: &mut Reader<'_>,
    rows: &[&[u8]],
    at: usize,
    stride: usize,
    reduce: impl FnOnce(&mut Reader<'_>, &[&[u8]]) -> Option<ReductionNode>,
) -> Option<ReductionNode> {
    let mut lengths = Stream::new();
    let mut values = Vec::new();
    for row in rows {
        let field = row.get(at..at + 24)?;
        values.extend(reader.vector(field, stride)?.chunks_exact(stride));
        lengths.append(&field[16..24]);
    }
    let elements = if values.is_empty() {
        None
    } else {
        Some(reduce(reader, &values)?)
    };
    Some(group([elements, lengths.finish()]))
}

pub(super) fn optional(
    reader: &mut Reader<'_>,
    rows: &[&[u8]],
    at: usize,
    reduce: impl FnOnce(&mut Reader<'_>, &[&[u8]]) -> Option<ReductionNode>,
) -> Option<ReductionNode> {
    let mut tags = Stream::new();
    let mut present = Vec::new();
    for &row in rows {
        let some = word(row, at) != HIGH;
        tags.word(u64::from(some));
        if some {
            present.push(row);
        }
    }
    let value = if present.is_empty() {
        None
    } else {
        Some(reduce(reader, &present)?)
    };
    Some(group([value, tags.finish()]))
}

// #115 0x3b69fd0. Arm 8 starts with the capacity of its first buffer
// in place of a separate tag. The other arms carry a high-bit tag.
pub(super) fn sixteen(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    use PFieldKind::*;
    let starts = [
        0, 1, 4, 8, 11, 12, 17, 20, 22, 24, 26, 27, 28, 31, 32, 33, 34,
    ];
    sparse(
        rows,
        &starts,
        |row| {
            let raw = word(row, 0);
            if raw < HIGH {
                Some(8)
            } else if raw == HIGH + 8 {
                None
            } else {
                usize::try_from(raw - HIGH).ok()
            }
        },
        |arm, rows| {
            Some(match arm {
                0 | 1 => {
                    let pair = lists(reader, rows, [(8, Bytes), (32, U8), (33, U8)])?;
                    if arm == 0 {
                        group([Some(pair)])
                    } else {
                        group([
                            Some(pair),
                            column(reader, rows, 64, U64)?,
                            column(reader, rows, 40, OptionBytes)?,
                        ])
                    }
                }
                2 => group([
                    column(reader, rows, 80, U64)?,
                    Some(vector(reader, rows, 8, 48, |reader, items| {
                        lists(reader, items, [(0, Address), (24, Bytes)])
                    })?),
                    Some(vector(reader, rows, 32, 32, |reader, items| {
                        lists(reader, items, [(0, U64), (8, Bytes)])
                    })?),
                    Some(optional(reader, rows, 56, |reader, active| {
                        vector(reader, active, 56, 21, |reader, items| {
                            lists(reader, items, [(0, Address), (20, U8)])
                        })
                    })?),
                ]),
                3 => lists(reader, rows, [(32, U64), (8, Bytes), (40, U8)])?,
                4 => {
                    let [words] = columns(rows, [(8, 16)]);
                    let mut counts = Stream::new();
                    for _ in rows {
                        counts.word(2);
                    }
                    group([Some(group([words, counts.finish()]))])
                }
                5 => lists(
                    reader,
                    rows,
                    [
                        (72, U64),
                        (24, Bytes),
                        (48, Bytes),
                        (80, U64),
                        (8, OptionU64),
                    ],
                )?,
                6 | 12 => lists(reader, rows, [(8, U64), (16, Address), (36, U8)])?,
                7 | 9 => lists(reader, rows, [(32, U64), (8, Bytes)])?,
                8 => {
                    let nested = group([
                        column(reader, rows, 0, Bytes)?,
                        column(reader, rows, 24, Bytes)?,
                        column(reader, rows, 72, OptionBytes)?,
                        Some(vector(reader, rows, 48, 24, |reader, items| {
                            column(reader, items, 0, Bytes)?
                        })?),
                    ]);
                    group([column(reader, rows, 96, U64)?, Some(nested)])
                }
                10 => lists(reader, rows, [(8, Bytes)])?,
                11 | 13..=15 => lists(reader, rows, [(8, U64)])?,
                _ => return None,
            })
        },
    )
}
