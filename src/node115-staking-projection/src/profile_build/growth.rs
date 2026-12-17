use crate::{
    profiles::{locate, Entry},
    word, ProjectedRow,
};

const LEAF: usize = 0x220;
const ROOT: usize = 0x280;

fn link(node: &mut [u8], parent: u64, edge: u16) {
    node[0x210..0x218].copy_from_slice(&parent.to_le_bytes());
    node[0x218..0x21a].copy_from_slice(&edge.to_le_bytes());
}

// Split a full leaf. Promote an existing key before opening the new slot,
// preserving inactive bytes in both allocations.
fn divide(left: &mut [u8], right: &mut [u8], slot: usize, row: ProjectedRow) -> [u8; 48] {
    let pivot = match slot {
        0..=4 => 4,
        5 | 6 => 5,
        _ => 6,
    };
    let separator = left[48 * pivot..48 * (pivot + 1)].try_into().unwrap();
    let tail = 10 - pivot;
    right[..48 * tail].copy_from_slice(&left[48 * (pivot + 1)..48 * 11]);
    left[0x21a..0x21c].copy_from_slice(&(pivot as u16).to_le_bytes());
    right[0x21a..0x21c].copy_from_slice(&(tail as u16).to_le_bytes());
    let (side, index, count) = if slot <= pivot {
        (left, slot, pivot)
    } else {
        (right, slot - pivot - 1, tail)
    };
    side.copy_within(index * 48..count * 48, (index + 1) * 48);
    side[index * 48..(index + 1) * 48].copy_from_slice(&row.to_bytes());
    side[0x21a..0x21c].copy_from_slice(&((count + 1) as u16).to_le_bytes());
    separator
}

pub(super) fn split(
    header: &mut [u8; 24],
    arena: &mut [u8],
    base: u64,
    row: ProjectedRow,
) -> Option<bool> {
    if word(header, 8)? != 0 || arena.len() < 2 * LEAF + ROOT {
        return Some(false);
    }
    base.checked_add((2 * LEAF + ROOT - 1) as u64)?;
    let Entry::Vacant { leaf, index } =
        locate(header, row, |a| arena.get(a.checked_sub(base)? as usize..))?
    else {
        return None;
    };
    if leaf != base {
        return None;
    }
    let sibling = base + LEAF as u64;
    let parent = sibling + LEAF as u64;
    let (left, rest) = arena.split_at_mut(LEAF);
    let (right, root) = rest.split_at_mut(LEAF);
    let separator = divide(left, right, index, row);
    link(left, parent, 0);
    link(right, parent, 1);
    root[..48].copy_from_slice(&separator);
    root[0x210..0x218].fill(0);
    root[0x21a..0x21c].copy_from_slice(&1u16.to_le_bytes());
    root[LEAF..LEAF + 8].copy_from_slice(&base.to_le_bytes());
    root[LEAF + 8..LEAF + 16].copy_from_slice(&sibling.to_le_bytes());
    header[..8].copy_from_slice(&parent.to_le_bytes());
    header[8..16].copy_from_slice(&1u64.to_le_bytes());
    header[16..].copy_from_slice(&12u64.to_le_bytes());
    Some(true)
}

#[test]
fn root_split_requires_complete_storage() {
    use crate::profile_insert::{insert, Outcome};
    let mut header = [0; 24];
    let mut arena = [0xa5; 2 * LEAF + ROOT];
    let row = |total| ProjectedRow {
        total,
        first: [0; 20],
        second: [0; 20],
    };
    for k in 0..11 {
        assert_eq!(
            insert(&mut header, &mut arena, 8, Some(8), row(k)),
            Some(Outcome::Inserted)
        );
    }
    let before = (header, arena);
    assert_eq!(
        split(&mut header, &mut arena[..1727], 8, row(11)),
        Some(false)
    );
    assert_eq!((header, arena), before);
    assert_eq!(split(&mut header, &mut arena, 8, row(11)), Some(true));
    assert_eq!(word(&arena, 2 * LEAF), Some(6));
    for k in 0..12 {
        assert_eq!(
            insert(&mut header, &mut arena, 8, None, row(k)),
            Some(Outcome::Duplicate)
        );
    }
}
