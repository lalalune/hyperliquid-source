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
        assert_eq!(outer(side, |_| {}).take_selected(&key(), &slots), Err(Tree));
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
