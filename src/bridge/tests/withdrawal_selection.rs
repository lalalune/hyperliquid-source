use bridge::state::{
    FinishedWithdrawals, WithdrawalHandoff, WithdrawalRows,
    WithdrawalSelectionStop::*,
    WithdrawalSide::{self, *},
};
use bridge::BridgeRequestKey;

fn key() -> BridgeRequestKey {
    BridgeRequestKey {
        address: [7; 20],
        word: 3,
    }
}
fn outer(side: WithdrawalSide, edit: impl FnOnce(&mut [u8; 72])) -> WithdrawalRows {
    let mut value = [0; 72];
    let desc = if side == At80 { 40 } else { 0 };
    value[desc] = 3;
    value[desc + 16] = 2;
    value[desc + 24] = 2;
    edit(&mut value);
    WithdrawalRows::from_sorted(side, 1, 0, vec![(key(), value)]).unwrap()
}
#[test]
fn both_wrapped_lookups_feed_finished_update() {
    let mut a = outer(At80, |v| {
        v[8..16].fill(255);
        v[16..36].fill(6);
        v[36..40].fill(9);
    });
    let mut b = outer(AtB8, |v| v[64] = 1);
    let mut x = [[0; 96]; 3];
    x[2][8..28].fill(6);
    x[0][8..28].fill(6);
    x[0][..8].fill(255);
    let mut y = [[0; 96]; 3];
    y[0][31] = 1;
    let mut finished = FinishedWithdrawals::with_capacity(1);
    let mut out = [0; 112];
    WithdrawalHandoff {
        key: key(),
        prefix: [0; 32],
        tagged_lookup: [1; 33],
    }
    .finish(
        &[5; 96],
        |k| {
            assert_eq!(a.take_selected(k, &x), Ok(true));
            assert_eq!(b.take_selected(k, &y), Ok(true));
            finished.put(k, [8; 12], &mut [0; 12]).unwrap();
        },
        &mut out,
    );
    assert_eq!(finished.entries().next(), Some(&(key(), [8; 12])));
    assert_eq!(&out[2..4], &[1, 5]);
}
#[test]
fn skip_miss_and_stops_keep_outer_removal() {
    for side in [At80, AtB8] {
        let (tag, desc, last) = if side == At80 {
            (0, 40, 35)
        } else {
            (32, 0, 64)
        };
        assert_eq!(
            outer(side, |v| v[tag] = 1).take_selected(&key(), &[]),
            Ok(false)
        );
        assert_eq!(
            outer(side, |v| v[desc..desc + 8]
                .copy_from_slice(&(1u64 << 63).to_le_bytes()))
            .take_selected(&key(), &[]),
            Err(Tree)
        );
        assert_eq!(
            outer(side, |_| {}).take_selected(&key(), &[]),
            Err(InvalidStorage)
        );
        let mut slots = [[0; 96]; 3];
        slots[0][0] = 1;
        slots[2][64] = 1;
        slots[2][72] = 8;
        slots[2][88] = 1;
        assert_eq!(
            outer(side, |v| v[last] = 2).take_selected(&key(), &slots),
            Ok(false)
        );
        let mut map = outer(side, |_| {});
        assert_eq!(map.take_selected(&key(), &slots), Err(Nonempty));
        assert_eq!(map.take_selected(&key(), &slots), Ok(false));
        slots[2][64] = 0;
        slots[2][71] = 128;
        assert_eq!(
            outer(side, |_| {}).take_selected(&key(), &slots),
            Err(NoVoter)
        );
    }
}

#[test]
fn payload_is_rootless_only_on_selection() {
    for side in [At80, AtB8] {
        let mut rows = outer(side, |_| {});
        let mut storage = [[0; 96]; 3];
        storage[0][8] = 1;
        storage[2][32..64].fill(255);
        assert_eq!(
            rows.take_result(&key(), &storage),
            Ok([Some(1), Some(0), None, Some(0)])
        );
        let absent = Ok([Some(0), None, None, None]);
        assert_eq!(rows.take_result(&key(), &storage), absent);
        storage[2][8] = 2;
        storage[0][8] = 3;
        assert_eq!(outer(side, |_| {}).take_result(&key(), &storage), absent);
        storage[2][8] = 0;
        storage[2][64] = 1;
        storage[2][88] = 1;
        assert_eq!(
            outer(side, |_| {}).take_result(&key(), &storage),
            Err(Nonempty)
        );
    }
}

#[test]
fn release_both_spans_before_backing_even_on_miss_or_skip() {
    for side in [At80, AtB8] {
        for mode in 0..3 {
            let mut slots = [[0; 96]; 3];
            for (index, slot) in slots.iter_mut().enumerate() {
                slot[32] = 2;
                slot[40] = 10 + index as u8;
                slot[64] = 3;
                slot[72] = 20 + index as u8;
            }
            slots[0][8] = 4;
            slots[2][8] = mode;
            let mut rows = outer(side, |v| {
                v[if side == At80 { 48 } else { 8 }] = 99;
                if mode == 2 {
                    v[if side == At80 { 0 } else { 32 }] = 1;
                }
            });
            let mut calls = vec![];
            assert_eq!(
                rows.take_with_cleanup(&key(), &slots, |p, n| calls.push((p, n))),
                Ok(mode == 0)
            );
            let expected = match side {
                At80 => vec![(12, 208), (22, 216), (10, 208), (20, 216), (99, 288)],
                AtB8 => vec![(12, 64), (10, 64), (99, 288)],
            };
            assert_eq!(calls, expected);
            assert_eq!(
                rows.take_with_cleanup(&key(), &slots, |_, _| panic!()),
                Ok(false)
            );
        }
    }
}

#[test]
fn cleanup_stops_at_tall_tree_after_prior_calls() {
    for side in [At80, AtB8] {
        let mut slots = [[0; 96]; 3];
        slots[2][32] = 1;
        slots[2][40] = 9;
        slots[0][8] = 1;
        slots[0][71] = 128;
        slots[0][72] = 8;
        slots[0][80] = 1;
        let mut calls = vec![];
        assert_eq!(
            outer(side, |_| {}).take_with_cleanup(&key(), &slots, |p, n| calls.push((p, n))),
            Err(Tree)
        );
        assert_eq!(calls, [(9, if side == At80 { 104 } else { 32 })]);
        let empty = |v: &mut [u8; 72]| v.fill(0);
        assert_eq!(
            outer(side, empty).take_with_cleanup(&key(), &[], |_, _| panic!()),
            Ok(false)
        );
    }
}

#[test]
fn discarded_handles_release_each_leaf_once_and_ignore_null_metadata() {
    for (side, first, second) in [(At80, 0x488, 0x328), (AtB8, 0x170, 0x10)] {
        for len in [0, 1, 11, 12] {
            let mut slots = [[0; 96]; 3];
            slots[0][8] = 1;
            for start in [32, 64] {
                slots[2][start + 7] = 128;
                slots[2][start + 16..start + 32].fill(255);
                slots[0][start + 7] = 128;
                slots[0][start + 8] = start as u8;
                slots[0][start + 24] = len;
            }
            let mut calls = vec![];
            let result = outer(side, |v| {
                v[if side == At80 { 48 } else { 8 }] = 9;
                v[if side == At80 { 0 } else { 32 }] = 1;
            })
            .take_with_cleanup(&key(), &slots, |p, n| calls.push((p, n)));
            if len == 12 {
                assert_eq!(result, Err(InvalidStorage));
                assert!(calls.is_empty());
            } else {
                assert_eq!(result, Ok(false));
                assert_eq!(calls, [(32, first), (64, second), (9, 288)]);
            }
        }
    }
}

#[test]
fn drain_child_edges_and_final_ancestor_chain() {
    for (side, start, leaf, parent) in [
        (At80, 32, 1160, 352),
        (At80, 64, 808, 0),
        (AtB8, 32, 368, 352),
        (AtB8, 64, 16, 0),
    ] {
        let mut slots = [[0; 96]; 3];
        let slot = &mut slots[2];
        slot[start + 7] = 128;
        slot[start + 8] = 1;
        slot[start + 16] = 2;
        slot[start + 24] = 71;
        let mut nodes = std::collections::BTreeMap::new();
        let mut expected = vec![];
        // Two six-way subtrees. Each leaf contributes five handles.
        let mut root = vec![0; leaf + 96];
        root[leaf - 6] = 1;
        for i in 0..2 {
            let branch = 2 + i;
            root[leaf + i * 8] = branch as u8;
            let mut internal = vec![0; leaf + 96];
            internal[parent] = 1;
            internal[leaf - 8] = i as u8;
            internal[leaf - 6] = 5;
            for j in 0..6 {
                let id = 4 + i * 6 + j;
                internal[leaf + j * 8] = id as u8;
                let mut child = vec![0; leaf];
                child[parent] = branch as u8;
                child[leaf - 8] = j as u8;
                child[leaf - 6] = 5;
                nodes.insert(id as u64, child);
                expected.push((id as u64, leaf as u64));
            }
            nodes.insert(branch as u64, internal);
            expected.push((branch as u64, (leaf + 96) as u64));
        }
        nodes.insert(1, root);
        expected.extend([(1, (leaf + 96) as u64), (91, 288)]);
        let run = |images: &std::collections::BTreeMap<u64, Vec<u8>>, storage: &[[u8; 96]]| {
            let mut calls = vec![];
            let result = outer(side, |v| {
                v[if side == At80 { 0 } else { 32 }] = 1;
                v[if side == At80 { 48 } else { 8 }] = 91;
            })
            .take_with_tree_cleanup(&key(), storage, images, |p, n| calls.push((p, n)));
            (result, calls)
        };
        let actual = run(&nodes, &slots);
        println!("drain {leaf} {:?}", actual.1);
        assert_eq!(actual, (Ok(false), expected.clone()));
        for (id, off) in [(10, parent), (10, leaf - 8), (3, leaf), (10, leaf - 5)] {
            let mut broken = nodes.clone();
            broken.get_mut(&id).unwrap()[off] ^= 1;
            assert_eq!(
                run(&broken, &slots),
                (Err(InvalidStorage), expected[..7].to_vec())
            );
        }
        for (off, bad) in [(16, 64), (24, 70), (24, 72)] {
            let mut broken = slots;
            broken[2][start + off] = bad;
            assert_eq!(run(&nodes, &broken).0, Err(InvalidStorage));
        }
    }
}

#[test]
fn selected_second_tree_checks_root_before_length_and_cleanup() {
    for (side, size) in [(At80, 808), (AtB8, 16)] {
        for (root, len) in [(0, 255), (9, 0), (9, 1)] {
            let mut slots = [[0; 96]; 3];
            slots[0][8] = 1;
            slots[2][71] = 128;
            slots[2][72] = root;
            slots[2][88] = len;
            if root == 0 {
                slots[2][80..96].fill(255);
            }
            let mut leaf = vec![0; size];
            leaf[size - 6] = len;
            let images = [(9, leaf)].into();
            let mut rows = outer(side, |v| v[if side == At80 { 48 } else { 8 }] = 7);
            let mut calls = vec![];
            let result =
                rows.take_with_tree_cleanup(&key(), &slots, &images, |p, n| calls.push((p, n)));
            assert_eq!(rows.entries().count(), 0);
            let payload = outer(side, |_| {}).take_result(&key(), &slots);
            if root != 0 && len != 0 {
                assert_eq!(payload, Err(NoVoter));
                assert_eq!(result, Err(NoVoter));
                assert!(calls.is_empty());
            } else {
                assert_eq!(payload, Ok([Some(1), Some(0), None, Some(0)]));
                assert_eq!(result, Ok(true));
                if root == 0 {
                    assert_eq!(calls, [(7, 288)]);
                } else {
                    assert_eq!(calls, [(9, size as u64), (7, 288)]);
                }
            }
            println!("{side:?} {root} {len} {result:?} {calls:?}");
        }
    }
}
