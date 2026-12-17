//! Member equality of the validator set steps (0x392b930).
use bridge::finalize_set::members::{Member, Members};
use bridge::finalize_set::EpochSet;

fn row(power: u64) -> Member {
    Member { power, first_address: [power as u8; 20], second_address: [!(power as u8); 20] }
}

/// 200 rows need more than one tree level.
fn rows() -> Vec<Member> {
    (0..200).map(row).collect()
}

#[test]
fn row_layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Member>(), 48);
    assert_eq!(
        [offset_of!(Member, power), offset_of!(Member, first_address), offset_of!(Member, second_address)],
        [0, 8, 0x1c]
    );
}

#[test]
fn insertion_order_does_not_matter() {
    let forward: Members = rows().into_iter().collect();
    let mut backward = Members::new();
    for member in rows().into_iter().rev() {
        backward.insert(member);
    }
    assert_eq!(forward, backward);
    assert_eq!(Members::new(), Members::new());
    assert_ne!(forward, Members::new());
}

#[test]
fn every_row_and_field_counts() {
    let all: Members = rows().into_iter().collect();
    for at in 0..200 {
        for field in 0..3 {
            let mut changed = rows();
            match field {
                0 => changed[at].power += 1000,
                1 => changed[at].first_address[19] ^= 1,
                _ => changed[at].second_address[19] ^= 1,
            }
            let changed: Members = changed.into_iter().collect();
            assert_eq!(changed.len(), all.len());
            assert_ne!(changed, all, "row {at} field {field}");
        }
        let mut short = all.clone();
        short.remove(&row(at as u64));
        assert_ne!(short, all);
    }
}

#[test]
fn epoch_set_compares_members_and_epoch() {
    let set = EpochSet { validators: rows().into_iter().collect::<Members>(), epoch: 7 };
    assert_eq!(set, set.clone());
    assert_ne!(set, EpochSet { epoch: 8, ..set.clone() });
    assert_ne!(set, EpochSet { validators: Members::new(), ..set.clone() });
}
