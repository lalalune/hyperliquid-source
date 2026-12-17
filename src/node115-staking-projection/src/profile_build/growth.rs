use crate::{
    profiles::{locate, Entry},
    short, word, ProjectedRow,
};

pub(super) const LEAF: usize = 0x220;
const ROOT: usize = 0x280;

fn link(node: &mut [u8], parent: u64, edge: u16) {
    node[0x210..0x218].copy_from_slice(&parent.to_le_bytes());
    node[0x218..0x21a].copy_from_slice(&edge.to_le_bytes());
}

fn pivot(slot: usize) -> usize {
    match slot {
        0..=4 => 4,
        5 | 6 => 5,
        _ => 6,
    }
}

// Move the upper keys and (for internal nodes) their child pointers.
// The promoted key and unused suffix remain in the left allocation.
fn divide(left: &mut [u8], right: &mut [u8], p: usize, internal: bool) -> [u8; 48] {
    let separator = left[48 * p..48 * (p + 1)].try_into().unwrap();
    let tail = 10 - p;
    right[..48 * tail].copy_from_slice(&left[48 * (p + 1)..48 * 11]);
    if internal {
        right[LEAF..LEAF + 8 * (tail + 1)].copy_from_slice(&left[LEAF + 8 * (p + 1)..ROOT]);
    }
    left[0x21a..0x21c].copy_from_slice(&(p as u16).to_le_bytes());
    right[0x21a..0x21c].copy_from_slice(&(tail as u16).to_le_bytes());
    separator
}

fn place(node: &mut [u8], slot: usize, key: [u8; 48], child: Option<u64>) -> Option<()> {
    let count = short(node, 0x21a)?;
    node.copy_within(slot * 48..count * 48, (slot + 1) * 48);
    node[slot * 48..(slot + 1) * 48].copy_from_slice(&key);
    if let Some(pointer) = child {
        let start = LEAF + 8 * (slot + 1);
        node.copy_within(start..LEAF + 8 * (count + 1), start + 8);
        node[start..start + 8].copy_from_slice(&pointer.to_le_bytes());
    }
    node[0x21a..0x21c].copy_from_slice(&((count + 1) as u16).to_le_bytes());
    Some(())
}

fn repair(arena: &mut [u8], base: u64, node: usize) -> Option<()> {
    for edge in 0..=short(arena, node + 0x21a)? {
        let child = word(arena, node + LEAF + 8 * edge)?.checked_sub(base)? as usize;
        link(&mut arena[child..], base + node as u64, edge as u16);
    }
    Some(())
}

// Private to the fresh, contiguous builder. All ancestors and links
// originate from earlier successful insertions into this same arena.
pub(super) fn split(
    header: &mut [u8; 24],
    arena: &mut [u8],
    base: u64,
    row: ProjectedRow,
    used: &mut usize,
) -> Option<bool> {
    let Entry::Vacant { leaf, index } =
        locate(header, row, |a| arena.get(a.checked_sub(base)? as usize..))?
    else {
        return None;
    };
    let mut node = leaf.checked_sub(base)? as usize;
    // Reserve the leaf sibling, one sibling per full ancestor, and a
    // new root only when the carry escapes the top.
    let mut end = used.checked_add(LEAF)?;
    let mut ancestor = word(arena, node + 0x210)?;
    loop {
        if ancestor == 0 {
            end = end.checked_add(ROOT)?;
            break;
        }
        let offset = ancestor.checked_sub(base)? as usize;
        if short(arena, offset + 0x21a)? < 11 {
            break;
        }
        end = end.checked_add(ROOT)?;
        ancestor = word(arena, offset + 0x210)?;
    }
    if end > arena.len() {
        return Some(false);
    }
    base.checked_add((end - 1) as u64)?;
    let mut slot = index;
    let mut key = row.to_bytes();
    let mut child = None;
    loop {
        let parent = word(arena, node + 0x210)?;
        let right = *used;
        let internal = child.is_some();
        *used += if internal { ROOT } else { LEAF };
        let p = pivot(slot);
        let (old, fresh) = arena.split_at_mut(right);
        let promoted = divide(&mut old[node..], fresh, p, internal);
        if slot <= p {
            place(&mut old[node..], slot, key, child)?;
        } else {
            place(fresh, slot - p - 1, key, child)?;
        }
        if internal {
            repair(arena, base, node)?;
            repair(arena, base, right)?;
        }
        child = Some(base + right as u64);
        key = promoted;
        if parent == 0 {
            let root = *used;
            *used += ROOT;
            let height = word(header, 8)? + 1;
            header[..8].copy_from_slice(&(base + root as u64).to_le_bytes());
            header[8..16].copy_from_slice(&height.to_le_bytes());
            arena[root + 0x210..root + 0x218].fill(0);
            arena[root + 0x21a..root + 0x21c].fill(0);
            arena[root + LEAF..root + LEAF + 8]
                .copy_from_slice(&(base + node as u64).to_le_bytes());
            node = root;
            slot = 0;
        } else {
            slot = short(arena, node + 0x218)?;
            node = parent.checked_sub(base)? as usize;
        }
        if short(arena, node + 0x21a)? < 11 {
            place(&mut arena[node..], slot, key, child)?;
            repair(arena, base, node)?;
            break;
        }
    }
    debug_assert_eq!(*used, end);
    let len = word(header, 16)?.wrapping_add(1);
    header[16..].copy_from_slice(&len.to_le_bytes());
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
    let mut used = LEAF;
    assert_eq!(
        split(&mut header, &mut arena[..1727], 8, row(11), &mut used),
        Some(false)
    );
    assert_eq!((header, arena), before);
    assert_eq!(
        split(&mut header, &mut arena, 8, row(11), &mut used),
        Some(true)
    );
    assert_eq!(word(&arena, 2 * LEAF), Some(6));
    for k in 0..12 {
        assert_eq!(
            insert(&mut header, &mut arena, 8, None, row(k)),
            Some(Outcome::Duplicate)
        );
    }
}

#[test]
fn cascade_preflights_all_allocations() {
    use crate::profile_insert::{insert, Outcome};
    let mut header = [0; 24];
    let mut arena = [0xa5; 13 * LEAF + 3 * ROOT];
    let mut used = LEAF;
    for total in (0..89).rev() {
        let row = ProjectedRow {
            total,
            first: [0; 20],
            second: [0; 20],
        };
        if insert(&mut header, &mut arena, 8, Some(8), row) == Some(Outcome::NeedsSplit) {
            if total == 0 {
                let before = (header, arena, used);
                let short_len = arena.len() - 1;
                assert_eq!(
                    split(&mut header, &mut arena[..short_len], 8, row, &mut used),
                    Some(false)
                );
                assert_eq!(before, (header, arena, used));
            }
            assert_eq!(
                split(&mut header, &mut arena, 8, row, &mut used),
                Some(true)
            );
        }
    }
    assert_eq!(used, arena.len());
    assert_eq!(word(&header, 16), Some(89));
    assert_eq!(word(&header, 8), Some(2));
}
