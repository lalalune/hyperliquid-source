//! Native profile set writes through the non-splitting path.
use super::{
    profiles::{locate, Entry},
    short, word, ProjectedRow,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Inserted,
    Duplicate,
    /// The native split branch is outside this implementation. No writes.
    NeedsSplit,
}

/// Insert a profile into a valid tree backed by a contiguous native view.
/// When the set is empty the caller supplies a fresh leaf address in the
/// view. None reports a local storage error, never a native return code.
pub fn insert(
    header: &mut [u8; 24],
    arena: &mut [u8],
    base: u64,
    fresh: Option<u64>,
    row: ProjectedRow,
) -> Option<Outcome> {
    let offset = |address: u64| usize::try_from(address.checked_sub(base)?).ok();
    let entry = locate(header, row, |a| arena.get(offset(a)?..))?;
    let (leaf, index) = match entry {
        Entry::Duplicate => return Some(Outcome::Duplicate),
        Entry::Empty => (fresh.filter(|&a| a != 0)?, 0),
        Entry::Vacant { leaf, index } => (leaf, index),
    };
    let node = arena.get_mut(offset(leaf)?..)?.get_mut(..0x220)?;
    let count = if entry == Entry::Empty {
        0
    } else {
        short(node, 0x21a)?
    };
    if count == 11 {
        return Some(Outcome::NeedsSplit);
    }
    let len = word(header, 16)?.wrapping_add(1);
    if entry == Entry::Empty {
        node[0x210..0x218].fill(0);
        header[..8].copy_from_slice(&leaf.to_le_bytes());
        header[8..16].fill(0);
    }
    let start = index * 48;
    node.copy_within(start..count * 48, start + 48);
    node[start..start + 48].copy_from_slice(&row.to_bytes());
    node[0x21a..0x21c].copy_from_slice(&((count + 1) as u16).to_le_bytes());
    header[16..].copy_from_slice(&len.to_le_bytes());
    Some(Outcome::Inserted)
}

#[test]
fn split_boundary_and_duplicate_precedence() {
    let mut header = [0; 24];
    let mut arena = [0xac; 0x220];
    let row = |total| ProjectedRow {
        total,
        first: [0; 20],
        second: [0; 20],
    };
    assert_eq!(
        insert(&mut header, &mut arena[..543], 8, Some(8), row(0)),
        None
    );
    assert_eq!(arena, [0xac; 0x220]);
    for total in (0..11).rev() {
        assert_eq!(
            insert(&mut header, &mut arena, 8, Some(8), row(total)),
            Some(Outcome::Inserted)
        );
    }
    let saved = (header, arena);
    assert_eq!(
        insert(&mut header, &mut arena, 8, None, row(10)),
        Some(Outcome::Duplicate)
    );
    assert_eq!(
        insert(&mut header, &mut arena, 8, None, row(11)),
        Some(Outcome::NeedsSplit)
    );
    assert_eq!((header, arena), saved);
}
