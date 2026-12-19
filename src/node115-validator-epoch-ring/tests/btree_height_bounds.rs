use core::cell::Cell;
use node115_validator_epoch_ring::{EpochLookup, InvalidView, lookup_epoch};

#[test]
fn lookup_epoch_and_admit_reject_btree_height_above_64() {
    // Self-referencing epoch B-tree node (0 keys, child[0] = 8).
    let mut epoch_node = [0u8; 0x280];
    epoch_node[0x278..0x280].copy_from_slice(&8u64.to_le_bytes());

    let mut map = [0u8; 32];
    for (slot, word) in map.chunks_exact_mut(8).zip([1u64 << 63, 8, 65, 1]) {
        slot.copy_from_slice(&word.to_le_bytes());
    }
    let calls = Cell::new(0usize);
    assert_eq!(
        lookup_epoch(&map, 1, |_| {
            calls.set(calls.get() + 1);
            Some(&epoch_node)
        }),
        Err(InvalidView::Bounds),
        "lookup_epoch must reject impossible B-tree height > 64"
    );
    assert_eq!(calls.get(), 0);

    // Self-referencing member B-tree node (0 keys, edge[0] = 8).
    let mut member_node = [0u8; 0x490];
    member_node[0x488..0x490].copy_from_slice(&8u64.to_le_bytes());

    let mut members = [0u8; 48];
    for (slot, word) in members.chunks_exact_mut(8).zip([1u64 << 63, 8, 65, 1]) {
        slot.copy_from_slice(&word.to_le_bytes());
    }
    let selected = EpochLookup::Selected {
        epoch: 1,
        members: &members,
    };
    // Control: contains_signer already rejects height > 64 on the exact same view.
    assert_eq!(
        selected.contains_signer(&[0u8; 20], |_| Some(&member_node)),
        Err(InvalidView::Bounds)
    );
    let admit_calls = Cell::new(0usize);
    assert_eq!(
        selected.admit(&[0u8; 32], |_| {
            admit_calls.set(admit_calls.get() + 1);
            Some(&member_node)
        }),
        Err(InvalidView::Bounds),
        "EpochLookup::admit must reject impossible B-tree height > 64 like contains_signer"
    );
    assert_eq!(admit_calls.get(), 0);
}
