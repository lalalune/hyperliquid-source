use bridge::state::{WithdrawalRows, WithdrawalSide::*};
use bridge::BridgeRequestKey;

fn key(i: usize) -> BridgeRequestKey {
    BridgeRequestKey {
        address: [(i / 2) as u8; 20],
        word: if i % 2 == 0 { 0 } else { u64::MAX },
    }
}

#[test]
fn all_small_ring_splits_and_removal_positions() {
    for side in [At80, AtB8] {
        for cap in 0usize..=9 {
            for head in 0..cap.max(1) {
                for len in 0..=cap {
                    let rows: Vec<_> = (0..len)
                        .map(|i| (key(i), std::array::from_fn(|j| (i + j) as u8)))
                        .collect();
                    let mut map =
                        WithdrawalRows::from_sorted(side, cap, head, rows.clone()).unwrap();
                    let before = map.clone();
                    assert_eq!(map.take(&key(len)), None);
                    assert_eq!(map, before);
                    for pos in 0..len {
                        let mut copy = map.clone();
                        let mut expected = rows.clone();
                        assert_eq!(copy.take(&key(pos)), Some(expected.remove(pos).1));
                        assert_eq!(
                            copy.head(),
                            (head + usize::from(pos < len.div_ceil(2))) % cap
                        );
                        assert!(copy.entries().eq(expected.iter()));
                        assert_eq!(copy.take(&key(pos)), None);
                    }
                }
            }
        }
    }
}

#[test]
fn sentinel_width_and_post_removal_order() {
    for (side, word, absent) in [
        (At80, 0xfeed_face_0000_0002u64, true),
        (AtB8, 2, false),
        (AtB8, (1 << 63) + 1, true),
        (AtB8, 1 << 63, false),
        (At80, (1 << 63) + 1, false),
    ] {
        let mut bytes = [0xaa; 72];
        bytes[..8].copy_from_slice(&word.to_le_bytes());
        let mut map = WithdrawalRows::from_sorted(side, 3, 2, vec![(key(2), bytes)]).unwrap();
        assert_eq!(map.take(&key(2)), (!absent).then_some(bytes));
        assert_eq!(map.head(), 0);
        assert_eq!(map.entries().count(), 0);
    }
    assert!(WithdrawalRows::from_sorted(At80, 2, 0, vec![(key(1), [0; 72]); 2]).is_none());
    assert!(WithdrawalRows::from_sorted(AtB8, 1, 1, vec![]).is_none());
}
