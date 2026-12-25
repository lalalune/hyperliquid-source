//! Height-zero alternative to the flat map at #115 VA 0x4d3e228.
use node115_stake_predicate::Observation;

/// Snapshot admission errors, not native return codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidTree {
    NotTree,
    Root,
    Height,
    Count,
    Order,
}

/// Evaluate a detached little-endian #115 tree map with at most one leaf.
/// Supply the 32-byte map header and the 320-byte root image iff its address
/// word is nonzero. The caller establishes their association. No native
/// address is followed. A null root ignores height and requires zero count.
/// As in [node115_stake_predicate::predicate], supply the complete selected-key traversal.
///
/// Keys must be nondecreasing. On equal keys the tree scan takes the first
/// weight, even though the total counts all slots. This describes a lookup
/// path, without asserting that native constructors produce duplicates.
pub fn tree_leaf_predicate(
    header: &[u8; 32],
    root: Option<&[u8; 320]>,
    selected: &[[u8; 20]],
) -> Result<Observation, InvalidTree> {
    let word = |offset: usize| u64::from_le_bytes(header[offset..offset + 8].try_into().unwrap());
    if word(0) != 1 << 63 {
        return Err(InvalidTree::NotTree);
    }
    if (word(8) != 0) != root.is_some() {
        return Err(InvalidTree::Root);
    }
    let Some(leaf) = root else {
        if word(24) != 0 {
            return Err(InvalidTree::Count);
        }
        return Ok(Observation {
            selected_sum: 0,
            total_sum: 0,
            passes: false,
        });
    };
    if word(16) != 0 {
        return Err(InvalidTree::Height);
    }
    let count = usize::from(u16::from_le_bytes([leaf[318], leaf[319]]));
    if count > 11 || count as u64 != word(24) {
        return Err(InvalidTree::Count);
    }

    let keys = &leaf[96..96 + count * 20];
    let (keys, _) = keys.as_chunks::<20>();
    if !keys.is_sorted() {
        return Err(InvalidTree::Order);
    }
    let weight = |i: usize| {
        let start = 8 + i * 8;
        u64::from_le_bytes(leaf[start..start + 8].try_into().unwrap())
    };
    let mut selected_sum = 0u64;
    for key in selected {
        let i = keys.partition_point(|candidate| candidate < key);
        if keys.get(i) == Some(key) {
            selected_sum = selected_sum.saturating_add(weight(i));
        }
    }
    let total_sum = (0..count).map(weight).fold(0u64, u64::saturating_add);
    Ok(Observation {
        selected_sum,
        total_sum,
        passes: 2 * u128::from(total_sum) < 3 * u128::from(selected_sum),
    })
}
