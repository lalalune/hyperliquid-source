//! Slot 32. Only variants with a complete descriptor projection in
//! the VTG evidence packets are accepted. A failed map, field or
//! candidate invalidates the entire capture.
use super::signature_trackers::{Collection, Reader};
use node115_abci::abci_hash::{
    ReductionRow,
    vtg_tracker::{
        P_DATAFUL_VARIANT, P_VARIANTS, PField, PFieldKind, VoteProjection, VtgEntryValue, VtgP,
        VtgRecord, VtgTrackerRootInput, reduce_vtg_tracker,
    },
};
use std::collections::{BTreeMap, BTreeSet};

fn qword(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

fn text_value(reader: &mut Reader<'_>, b: &[u8], optional: bool) -> Option<PField> {
    if optional && qword(b) == 1 << 63 {
        return Some(PField::Optional(None));
    }
    let raw = reader.vector(b, 1)?.to_vec();
    Some(if optional {
        PField::Optional(Some(raw))
    } else {
        PField::Value(raw)
    })
}

pub(super) fn field(reader: &mut Reader<'_>, kind: PFieldKind, b: &[u8]) -> Option<PField> {
    use PFieldKind::*;
    Some(match kind {
        Bytes | OptionBytes => text_value(reader, b, kind == OptionBytes)?,
        OptionU8 | OptionTag2 => PField::Optional((b[0] != 2).then(|| b.to_vec())),
        OptionTagged4 | OptionAddress => PField::Optional(match b[0] {
            0 => None,
            1 => Some(b[1..].to_vec()),
            _ => return None,
        }),
        OptionTag3 => PField::Optional((b[0] != 3).then(|| b.to_vec())),
        OptionRaw8 => PField::Optional((qword(b) != 0).then(|| b.to_vec())),
        OptionU64 | OptionRaw4 => {
            let start = if kind == OptionRaw4 { 4 } else { 8 };
            PField::Optional((b[..4] == 1u32.to_le_bytes()).then(|| b[start..].to_vec()))
        }
        _ if kind.entry_kinds().is_some() => {
            let (key_kind, value_kind) = kind.entry_kinds()?;
            let layout = match kind {
                MapBytes | MapBytesOptionBytes => Collection::Names,
                MapBytesU64 => Collection::NameWords,
                MapBytesRaw4 => Collection::NameDwords,
                MapBytesU8 => Collection::Tags,
                MapRaw32U8 => Collection::HashTags,
                MapAddressU8 => Collection::AddressTags,
                MapU64U8 => Collection::WordTags,
                MapAddressU64 => Collection::Balances,
                MapBytesGroup => Collection::NameGroups,
                MapTagGroup => Collection::TagGroups,
                _ => return None,
            };
            let mut values = Vec::new();
            let mut seen = BTreeSet::new();
            for (stored, item) in layout.rows(reader, b)? {
                // String keys compare by content. Every other key is
                // an inline field with no trailing ring padding.
                let key = if key_kind == Bytes {
                    reader.vector(stored, 1)?
                } else {
                    stored
                };
                if !seen.insert(key) {
                    return None;
                }
                values.push((
                    PField::Value(key.to_vec()),
                    field(reader, value_kind, item)?,
                ));
            }
            PField::Map(values)
        }
        NamedPairs => {
            let name = reader.vector(b, 1)?.to_vec();
            let pairs = reader
                .vector(&b[24..], 16)?
                .chunks_exact(16)
                .map(|row| (qword(row), row[8]))
                .collect();
            PField::NamedPairs(name, pairs)
        }
        Dwords => PField::Dwords(set(reader, b)?),
        Words => PField::Words(reader.vector(b, 8)?.as_chunks::<8>().0.to_vec()),
        Addresses => PField::Addresses(reader.vector(b, 20)?.as_chunks::<20>().0.to_vec()),
        InnerVote => {
            let key = super::validator_votes::nested_key(reader, b)?;
            PField::Vote(VoteProjection::new(&key)?)
        }
        InlineChoice | OptionalStrings | ThreeWay | BalanceChoice | OptionalVote | OuterVote => {
            const HIGH: u64 = 1 << 63;
            let word = qword(b);
            let tag = match kind {
                // At 0x46f4cc0 values 0 and 1 underflow the
                // subtraction by two. Both select branch 1.
                InlineChoice if word < 2 => 1,
                InlineChoice if word < 20 => (word - 2) as u8,
                OptionalStrings => u8::from(word != HIGH),
                // Tree tag and ordinary capacities share case 2.
                BalanceChoice if word <= HIGH => 2,
                ThreeWay if word < HIGH => 0,
                ThreeWay if word == HIGH => 1,
                ThreeWay if word == HIGH + 1 => 2,
                BalanceChoice => u8::try_from(word - HIGH - 1).ok()?,
                OptionalVote => u8::from(word != HIGH + 20),
                // A nested key occupies the full 176 bytes. The
                // explicit unused tag 5 is rejected by nested_key.
                OuterVote if word < HIGH + 13 => 5,
                OuterVote => u8::try_from(word - HIGH - 13).ok()?,
                _ => return None,
            };
            let arm = kind.alternative(tag)?;
            let mut fields = Vec::new();
            for &(_, offset, sub) in arm.fields {
                fields.push(field(reader, sub, b.get(offset..offset + sub.size()?)?)?);
            }
            PField::Alternative(tag, fields)
        }
        _ if kind.group().is_some() => {
            let mut fields = Vec::new();
            for &(offset, sub) in kind.group()? {
                fields.push(field(reader, sub, b.get(offset..offset + sub.size()?)?)?);
            }
            PField::Group(fields)
        }
        Unmapped => return None,
        _ => PField::Value(b[..kind.width()?].to_vec()),
    })
}

// Jump table at 0x7d972c. Descriptor order, not physical field order,
// determines the nested children. Words below 0x14 select a second
// dispatch over the same storage, including the leading word.
pub(super) fn p_value(reader: &mut Reader<'_>, b: &[u8]) -> Option<VtgP> {
    let raw = qword(b);
    let variant = if raw < 0x14 {
        P_DATAFUL_VARIANT
    } else {
        let index = u8::try_from(raw - 0x14).ok()?;
        // Explicit tag 0x61 has no entry in the inner switch.
        if index == P_DATAFUL_VARIANT {
            return None;
        }
        index
    };
    let (_, kinds) = P_VARIANTS.get(usize::from(variant))?;
    let offsets: &[usize] = match variant {
        P_DATAFUL_VARIANT => &[0],
        0x19 | 0x1b | 0x1c | 0x25 | 0x30 | 0x31 | 0x38 => &[9, 8],
        0x1a | 0x37 => &[16, 8],
        0x1e => &[48, 8],
        0x21 => &[8, 12],
        0x24 => &[56, 8, 32],
        0x23 => &[24, 8, 48],
        0x27 => &[8, 112],
        0x26 | 0x3d | 0x69 => &[8, 16],
        0x2a => &[56, 8, 32],
        0x34 => &[24, 8],
        0x40 => &[8, 32, 40],
        0x41..=0x44 | 0x60 => &[8, 32],
        0x48 => &[16, 8, 17],
        0x50 => &[72, 24, 48, 8],
        0x5d => &[56, 8, 32],
        0x59 => &[8, 56, 88],
        0x5a => &[8, 24, 40, 56, 72, 88, 104, 120],
        _ if kinds.is_empty() => &[],
        _ if kinds.len() == 1 => &[8],
        _ => return None,
    };
    if offsets.len() != kinds.len() {
        return None;
    }
    let mut fields = Vec::new();
    for (&kind, &at) in kinds.iter().zip(offsets) {
        fields.push(field(reader, kind, b.get(at..at + kind.size()?)?)?);
    }
    VtgP::new(variant, fields).ok()
}

fn set<const N: usize>(reader: &mut Reader<'_>, b: &[u8]) -> Option<Vec<[u8; N]>> {
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let layout = match N {
        4 => Collection::Dwords,
        32 => Collection::Hashes,
        20 => Collection::Addresses,
        _ => return None,
    };
    for (r, _) in layout.rows(reader, b)? {
        let key: [u8; N] = r.try_into().ok()?;
        if !seen.insert(key) {
            return None;
        }
        result.push(key);
    }
    Some(result)
}

fn read(reader: &mut Reader<'_>, b: &[u8]) -> Option<VtgTrackerRootInput> {
    let name = reader.vector(b, 1)?;
    std::str::from_utf8(name).ok()?;
    let mut records = Vec::new();
    for (_, r) in Collection::VtgRecords.rows(reader, &b[24..])? {
        // The option check at 0x532e645 is only a dword. The
        // subsequent P dispatch reads the entire first qword.
        let candidate = if r[..4] == 0x86u32.to_le_bytes() {
            None
        } else {
            Some(p_value(reader, &r[..0xf0])?)
        };
        let mut entries = Vec::new();
        for (entry, values) in Collection::VtgEntries.rows(reader, &r[0xf0..])? {
            let key = p_value(reader, entry)?;
            let first = set(reader, values)?;
            let second = set(reader, &values[0x20..])?;
            entries.push((key, VtgEntryValue { first, second }));
        }
        records.push(VtgRecord { candidate, entries });
    }
    Some(VtgTrackerRootInput {
        name: name.to_vec(),
        records,
    })
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let input = read(&mut Reader::new(inputs), &image[0x3d40..0x3d78])?;
    Some(ReductionRow {
        index: 32,
        value: reduce_vtg_tracker(&input),
    })
}
