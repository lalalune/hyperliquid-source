use clearinghouse::position_risk::{
    user_entry_notional_bits, user_position_size, PositionRiskRecord, UserPositions,
};
use std::collections::{BTreeMap, VecDeque};

fn position(signed_size: i64, entry_ntl: i64) -> PositionRiskRecord {
    PositionRiskRecord {
        tag: 1,
        divisor: 7,
        stored_balance: 900,
        signed_size,
        entry_ntl,
    }
}

#[test]
fn full_asset_keys_and_both_position_words_survive_ring_wrap_and_tree_lookup() {
    let user = [1; 20];
    let rows = [
        (0, position(-5, 12)),
        (10_000, position(3, -2)),
        (20_000, position(0, 0)),
        (u64::MAX, position(i64::MIN, 61)),
    ];
    let mut ring = VecDeque::with_capacity(rows.len());
    ring.push_back(rows[1]);
    ring.push_front(rows[0]);
    ring.extend(&rows[2..]);
    assert!(!ring.as_slices().1.is_empty());

    for positions in [UserPositions::Ring(ring), UserPositions::Tree(rows.into())] {
        let users = BTreeMap::from([(user, positions)]);
        for (asset, size, bits) in [
            (0, -5, Some(12)),
            (10_000, 3, Some(u64::MAX - 1)),
            (20_000, 0, Some(0)),
            (30_000, 0, None),
            (u64::MAX, i64::MIN, Some(61)),
        ] {
            assert_eq!(user_position_size(&users, &user, asset), size);
            assert_eq!(user_entry_notional_bits(&users, &user, asset), bits);
        }
        let mut absent = user;
        absent[19] ^= 1;
        assert_eq!(user_position_size(&users, &absent, 0), 0);
        assert_eq!(user_entry_notional_bits(&users, &absent, 0), None);
    }
}
