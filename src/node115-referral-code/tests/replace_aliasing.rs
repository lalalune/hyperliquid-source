use node115_referral_code::{
    index::{
        insert::{
            modify_with_buffers, occupied,
            threshold::{modify, modify_with_trees, TreeStorage},
            ModifyOutcome,
        },
        lookup_referrer,
        vacant::Copies,
    },
    volume::{Allocations, SnapshotError},
    Status,
};
use std::collections::BTreeMap;

#[test]
fn tree_modify_rejects_old_string_aliasing_live_tree_node() {
    let mut state = [0u8; 0x138];
    let mut memory = BTreeMap::new();

    for i in 0u8..64 {
        let code = if i == 0 {
            String::new()
        } else {
            format!("c{i:02}")
        };
        let buffers = if i == 0 {
            [Some(1), Some(2)]
        } else {
            [None, None]
        };
        let copies = Copies {
            key: 1000 + u64::from(i) * 200,
            value: 1000 + u64::from(i) * 200 + 100,
        };
        assert_eq!(
            modify_with_buffers(&mut state, [i; 20], &code, 0, &mut memory, copies, buffers),
            Ok(ModifyOutcome::Complete(Status::Accepted))
        );
    }

    // Entry 64 converts both 64-row deques into paired trees:
    // ADDRESS root = 10, leaves = 11..=16; CODE root = 20, leaves = 21..=26.
    let convert_storage = TreeStorage {
        address: [10, 11, 12, 13, 14, 15, 16],
        code: [20, 21, 22, 23, 24, 25, 26],
        split: [Some(17), Some(27)],
        copies: Copies {
            key: 50_000,
            value: 50_100,
        },
    };
    assert_eq!(
        modify_with_trees(&mut state, [64; 20], "c64", 0, &mut memory, convert_storage),
        Ok(ModifyOutcome::Complete(Status::Accepted))
    );

    let next_storage = TreeStorage {
        address: [0; 7],
        code: [30, 31, 32, 33, 34, 35, 36],
        split: [None, Some(37)],
        copies: Copies {
            key: 60_000,
            value: 60_100,
        },
    };

    // Alias user [0; 20]'s old empty-code value descriptor in ADDRESS leaf 11 to live nodes
    // (11 = address leaf, 10 = ADDRESS root, 20 = CODE root).
    for aliased_id in [11u64, 10, 20] {
        let mut s = state;
        let mut mem = memory.clone();
        let leaf = mem.get_mut(&11).unwrap();
        leaf[0..8].copy_from_slice(&1u64.to_le_bytes()); // cap = 1
        leaf[8..16].copy_from_slice(&aliased_id.to_le_bytes()); // ptr = live tree node
        leaf[16..24].copy_from_slice(&0u64.to_le_bytes()); // len = 0 ("")
        let before = (s, mem.clone());

        assert_eq!(
            modify(&mut s, [0; 20], "new", 1, &mut mem, next_storage),
            Err(SnapshotError::InvalidLayout),
            "aliased value id {aliased_id} must be rejected"
        );
        assert_eq!((s, mem), before);
    }

    // Also verify aliasing via the CODE tree key descriptor (leaf 21, slot 0 -> offset 8..32).
    let mut s = state;
    let mut mem = memory.clone();
    let code_leaf = mem.get_mut(&21).unwrap();
    code_leaf[8..16].copy_from_slice(&1u64.to_le_bytes());
    code_leaf[16..24].copy_from_slice(&10u64.to_le_bytes());
    code_leaf[24..32].copy_from_slice(&0u64.to_le_bytes());
    let before = (s, mem.clone());
    assert_eq!(
        modify(&mut s, [0; 20], "new", 1, &mut mem, next_storage),
        Err(SnapshotError::InvalidLayout)
    );
    assert_eq!((s, mem), before);

    // Sanity check: unmodified snapshot remains readable.
    let view: Allocations = memory.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    assert!(lookup_referrer(&state[0xf8..], &view, &[0; 20]).unwrap().occupied);
}

#[test]
fn occupied_modify_rejects_old_string_aliasing_address_tree_root() {
    let mut state = [0u8; 0x138];
    let mut memory = BTreeMap::new();
    for i in 0u8..64 {
        let code = if i == 0 {
            String::new()
        } else {
            format!("c{i:02}")
        };
        let buffers = if i == 0 {
            [Some(1), Some(2)]
        } else {
            [None, None]
        };
        let copies = Copies {
            key: 1000 + u64::from(i) * 200,
            value: 1000 + u64::from(i) * 200 + 100,
        };
        assert_eq!(
            modify_with_buffers(&mut state, [i; 20], &code, 0, &mut memory, copies, buffers),
            Ok(ModifyOutcome::Complete(Status::Accepted))
        );
    }

    // Code collision converts ADDRESS to a tree (root = 10, leaves = 11..=16)
    // while CODE stays a 64-entry deque (buffer = 2).
    let collision_storage = TreeStorage {
        address: [10, 11, 12, 13, 14, 15, 16],
        code: [0; 7],
        split: [None, None],
        copies: Copies {
            key: 50_000,
            value: 50_100,
        },
    };
    assert_eq!(
        modify_with_trees(&mut state, [64; 20], "c01", 0, &mut memory, collision_storage),
        Ok(ModifyOutcome::Complete(Status::CodeTaken))
    );

    // Alias user [0; 20]'s old empty-code descriptor in leaf 11 to ADDRESS root 10 (!= left 11, != right 2).
    let leaf = memory.get_mut(&11).unwrap();
    leaf[0..8].copy_from_slice(&1u64.to_le_bytes());
    leaf[8..16].copy_from_slice(&10u64.to_le_bytes());
    leaf[16..24].copy_from_slice(&0u64.to_le_bytes());
    let before = (state, memory.clone());

    assert_eq!(
        occupied::modify(
            &mut state,
            [0; 20],
            "new",
            1,
            &mut memory,
            Copies {
                key: 60_000,
                value: 60_100,
            },
            [None, None],
        ),
        Err(SnapshotError::InvalidLayout)
    );
    assert_eq!((state, memory), before);
}
