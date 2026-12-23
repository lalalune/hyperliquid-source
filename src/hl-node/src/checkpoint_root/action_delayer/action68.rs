//! Delayed action 68. The first byte selects one of 18 arms at
//! 0x37bac60. Arm 17 reaches two more sparse tables.
use super::{
    BTreeSet, Collection,
    PFieldKind::*,
    Reader, ReductionNode, Stream, columns, group, lists,
    optional::column,
    records,
    sparse::{optional, sparse, vector},
    word,
};

const HIGH: u64 = 1 << 63;

fn details(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    // 0x37ba9f0. Byte 32 is the presence tag, byte 53 is independent.
    lists(
        reader,
        rows,
        [(0, Bytes), (24, U64), (32, OptionAddress), (53, U8)],
    )
}

// 0x3c52480, 0x3c59cb0 and 0x3c4eff0 use the same key visitor.
// Payloads differ. Counts and key uniqueness restart at every map.
fn labels(reader: &mut Reader<'_>, rows: &[&[u8]], kind: Collection) -> Option<ReductionNode> {
    let mut keys = Stream::new();
    let mut values = Vec::new();
    let mut lengths = Stream::new();
    for row in rows {
        let field = &row[8..40];
        let mut seen = BTreeSet::new();
        for (raw, value) in kind.rows(reader, field)? {
            let key = reader.vector(raw, 1)?;
            if !seen.insert(key) {
                return None;
            }
            keys.word(key.len() as u64);
            keys.append(key);
            values.push(value);
        }
        lengths.append(&field[24..32]);
    }
    let items = if values.is_empty() {
        None
    } else {
        Some(match kind {
            Collection::NameOptionWords => column(reader, &values, 0, OptionU64)??,
            Collection::Tags => column(reader, &values, 0, Tag3)??,
            Collection::NameFlags => lists(reader, &values, [(0, Bytes), (24, U8)])?,
            _ => return None,
        })
    };
    Some(group([keys.finish(), items, lengths.finish()]))
}

// 0x4734b90 visits byte 1 before the address and byte 0. At 0x44f3140
// the first eight spellings share arm 15 and emit their own ordinal.
fn members(rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut nested = Stream::new();
    let mut tags = Stream::new();
    for item in rows {
        match item[1] {
            raw @ 0..=7 => {
                nested.word(u64::from(raw));
                tags.word(15);
            }
            raw @ 8..=22 => tags.word(u64::from(raw - 8)),
            _ => return None,
        }
    }
    let kind = group([
        nested.finish().map(|words| group([Some(words)])),
        tags.finish(),
    ]);
    let [address, flag] = columns(rows, [(2, 20), (0, 1)]);
    Some(group([Some(kind), address, flag]))
}

fn inner(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    // 0x37bdfe0. The vector capacity of arm 5 occupies the tag position.
    sparse(
        rows,
        &[0, 1, 2, 3, 4, 5, 6, 8],
        |b| {
            let raw = word(b, 0);
            if raw < HIGH {
                Some(5)
            } else if raw == HIGH + 5 {
                None
            } else {
                usize::try_from(raw - HIGH).ok()
            }
        },
        |arm, rows| {
            Some(match arm {
                0..=2 => lists(reader, rows, [(8, U8)])?,
                3 => {
                    let fields = vector(reader, rows, 8, 16, |reader, items| {
                        lists(reader, items, [(8, Raw4), (0, U64)])
                    })?;
                    group([Some(group([Some(fields), column(reader, rows, 32, U8)?]))])
                }
                4 => group([Some(optional(reader, rows, 8, |reader, present| {
                    vector(reader, present, 8, 4, |reader, items| {
                        column(reader, items, 0, Raw4)?
                    })
                })?)]),
                5 => group([Some(records::payload(reader, rows, 14)?)]),
                6 => lists(reader, rows, [(32, Address), (8, Bytes)])?,
                _ => return None,
            })
        },
    )
}

fn choice(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    // 0x37bd740 diverts high tag 7 to a map. All other valid spellings
    // share the address at +88 and the complete nested value at +0.
    let fields: Vec<_> = rows.iter().map(|b| &b[8..120]).collect();
    sparse(
        &fields,
        &[0, 2, 3],
        |b| Some(usize::from(word(b, 0) == HIGH + 7)),
        |arm, rows| {
            if arm == 1 {
                return lists(reader, rows, [(8, MapBytes)]);
            }
            Some(group([
                column(reader, rows, 88, Address)?,
                Some(inner(reader, rows)?),
            ]))
        },
    )
}

pub(super) fn payload(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let starts = [
        0, 4, 8, 12, 14, 16, 18, 19, 20, 21, 22, 23, 25, 26, 27, 28, 33, 36, 38,
    ];
    sparse(
        rows,
        &starts,
        |b| Some(usize::from(b[0])),
        |arm, rows| {
            Some(match arm {
                0 | 1 => {
                    let first = if arm == 0 {
                        lists(
                            reader,
                            rows,
                            [(64, Bytes), (117, U8), (88, Bytes), (112, Raw4), (116, U8)],
                        )?
                    } else {
                        column(reader, rows, 64, Group56)??
                    };
                    let second = optional(reader, rows, 8, |reader, active| {
                        let fields: Vec<_> = active.iter().map(|b| &b[8..64]).collect();
                        details(reader, &fields)
                    })?;
                    group([
                        column(reader, rows, 144, OptionU64)?,
                        Some(first),
                        column(reader, rows, 120, Bytes)?,
                        Some(second),
                    ])
                }
                2 => group([
                    column(reader, rows, 72, Bytes)?,
                    column(reader, rows, 8, MapBytes)?,
                    Some(vector(reader, rows, 96, 32, |reader, items| {
                        column(reader, items, 0, MapBytes)?
                    })?),
                    column(reader, rows, 40, MapBytes)?,
                ]),
                3 => lists(reader, rows, [(8, Bytes), (1, U8)])?,
                4 => lists(reader, rows, [(8, Bytes), (32, NamedPairs)])?,
                5 => lists(reader, rows, [(24, Bytes), (1, Address)])?,
                6 => lists(reader, rows, [(8, MapBytesRaw4)])?,
                7 => group([Some(labels(reader, rows, Collection::NameOptionWords)?)]),
                8..=10 => lists(reader, rows, [(8, MapBytes)])?,
                11 => group([
                    column(reader, rows, 8, Bytes)?,
                    Some(vector(reader, rows, 32, 22, |_, items| members(items))?),
                ]),
                12 => group([Some(labels(reader, rows, Collection::Tags)?)]),
                13 => group([Some(labels(reader, rows, Collection::NameFlags)?)]),
                14 => lists(reader, rows, [(8, Bytes)])?,
                15 => group([
                    column(reader, rows, 32, Bytes)?,
                    column(reader, rows, 56, Bytes)?,
                    column(reader, rows, 80, Bytes)?,
                    column(reader, rows, 8, OptionBytes)?,
                    Some(vector(reader, rows, 104, 24, |reader, items| {
                        column(reader, items, 0, Bytes)?
                    })?),
                ]),
                16 => {
                    let fields: Vec<_> = rows.iter().map(|b| &b[56..112]).collect();
                    group([
                        column(reader, rows, 8, Bytes)?,
                        column(reader, rows, 32, Bytes)?,
                        Some(details(reader, &fields)?),
                    ])
                }
                17 => group([
                    column(reader, rows, 120, Bytes)?,
                    Some(choice(reader, rows)?),
                ]),
                _ => return None,
            })
        },
    )
}
