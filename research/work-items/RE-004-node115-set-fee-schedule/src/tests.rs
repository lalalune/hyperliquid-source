use super::*;
use std::mem::{offset_of, size_of};

fn address(n: u8) -> Address {
    Address([n; 20])
}

fn rates(n: f64) -> Rates {
    Rates {
        cross: n,
        add: n / 2.0,
        spot_cross: n * 2.0,
        spot_add: n / 4.0,
    }
}

fn weights(n: u8) -> Weights {
    Weights {
        map: L1Map::Small((0..n).map(|i| (address(i), u64::from(i) + 1)).collect()),
    }
}

fn schedule() -> Schedule {
    Schedule {
        rates: rates(0.5),
        tiers: Tiers {
            vip: vec![VipTier {
                rates: rates(0.25),
                cutoff: 5,
                extra: 1.0,
            }],
            maker: vec![MakerTier {
                cutoff: 0.1,
                add: -0.1,
            }],
        },
        referral: 0.04,
        burn: 0.3,
        treasury: address(7),
        weights: weights(3),
        stake: Stake {
            rows: vec![(0.0, 0.0), (10.0, 0.05)],
        },
        enabled: false,
    }
}

fn text(schedule: &Schedule) -> String {
    format!("{schedule:?}")
}

#[test]
fn layout() {
    assert_eq!((size_of::<Schedule>(), size_of::<Update>()), (0xb0, 0xc8));
    // Offsets read from the target's accesses.
    let schedule = [
        offset_of!(Schedule, rates),
        offset_of!(Schedule, tiers),
        offset_of!(Schedule, referral),
        offset_of!(Schedule, burn),
        offset_of!(Schedule, treasury),
        offset_of!(Schedule, weights),
        offset_of!(Schedule, stake),
        offset_of!(Schedule, enabled),
    ];
    assert_eq!(schedule, [0x68, 0, 0x88, 0x90, 0x98, 0x48, 0x30, 0xac]);
    let update = [
        offset_of!(Update, rates),
        offset_of!(Update, tiers),
        offset_of!(Update, referral),
        offset_of!(Update, treasury),
        offset_of!(Update, burn),
        offset_of!(Update, weights),
        offset_of!(Update, stake),
        offset_of!(Update, enabled),
    ];
    assert_eq!(update, [0, 0x48, 0x28, 0xb0, 0x38, 0x90, 0x78, 0xc5]);
    assert_eq!(size_of::<Result<(), Failure>>(), 112);
}

#[test]
fn an_empty_update_changes_nothing() {
    let mut s = schedule();
    assert!(set_fee_schedule(&mut s, Update::default()).is_ok());
    assert_eq!(text(&s), text(&schedule()));
}

#[test]
fn each_field_is_replaced_alone() {
    let updates: [(Update, fn(&mut Schedule)); 8] = [
        (
            Update {
                rates: Some(rates(3.0)),
                ..Default::default()
            },
            |s| s.rates = rates(3.0),
        ),
        (
            Update {
                tiers: Some(Tiers {
                    vip: vec![],
                    maker: vec![],
                }),
                ..Default::default()
            },
            |s| {
                s.tiers = Tiers {
                    vip: vec![],
                    maker: vec![],
                }
            },
        ),
        (
            Update {
                referral: Some(0.5),
                ..Default::default()
            },
            |s| s.referral = 0.5,
        ),
        (
            Update {
                treasury: Some(address(9)),
                ..Default::default()
            },
            |s| s.treasury = address(9),
        ),
        (
            Update {
                burn: Some(0.6),
                ..Default::default()
            },
            |s| s.burn = 0.6,
        ),
        (
            Update {
                weights: Some(weights(5)),
                ..Default::default()
            },
            |s| s.weights = weights(5),
        ),
        (
            Update {
                stake: Some(Stake {
                    rows: vec![(1.0, 2.0)],
                }),
                ..Default::default()
            },
            |s| {
                s.stake = Stake {
                    rows: vec![(1.0, 2.0)],
                }
            },
        ),
        (
            Update {
                enabled: Some(true),
                ..Default::default()
            },
            |s| s.enabled = true,
        ),
    ];
    for (update, edit) in updates {
        let (mut got, mut want) = (schedule(), schedule());
        assert!(set_fee_schedule(&mut got, update).is_ok());
        edit(&mut want);
        assert_ne!(text(&want), text(&schedule()));
        assert_eq!(text(&got), text(&want));
    }
}

#[test]
fn an_invalid_result_leaves_the_schedule_alone() {
    let mut s = schedule();
    // Valid fields supplied with the bad one are dropped too.
    let update = Update {
        burn: Some(-1.0),
        referral: Some(0.5),
        weights: Some(weights(5)),
        ..Default::default()
    };
    let result = set_fee_schedule(&mut s, update);
    assert!(matches!(result, Err(Failure::InvalidSchedule)));
    assert_eq!(text(&s), text(&schedule()));
}

#[test]
fn the_whole_new_schedule_is_checked() {
    // The stored schedule is invalid; the update repairs it.
    let mut s = Schedule {
        burn: -1.0,
        ..schedule()
    };
    assert!(
        set_fee_schedule(
            &mut s,
            Update {
                referral: Some(0.5),
                ..Default::default()
            }
        )
        .is_err()
    );
    assert!(
        set_fee_schedule(
            &mut s,
            Update {
                burn: Some(0.3),
                ..Default::default()
            }
        )
        .is_ok()
    );
    assert_eq!(text(&s), text(&schedule()));
}

#[test]
fn a_tree_map_is_cloned_and_replaced() {
    let tree = || Weights {
        map: L1Map::Large((0..5).map(|i| (address(i), 1)).collect()),
    };
    let mut s = Schedule {
        weights: tree(),
        ..schedule()
    };
    assert!(
        set_fee_schedule(
            &mut s,
            Update {
                enabled: Some(true),
                ..Default::default()
            }
        )
        .is_ok()
    );
    assert!(matches!(&s.weights.map, L1Map::Large(tree) if tree.len() == 5));
    assert!(
        set_fee_schedule(
            &mut s,
            Update {
                weights: Some(weights(2)),
                ..Default::default()
            }
        )
        .is_ok()
    );
    assert!(matches!(&s.weights.map, L1Map::Small(rows) if rows.len() == 2));
    assert_eq!(set_weight(&mut s.weights.map, address(1), 8), Some(2));
    assert_eq!(remove_weight(&mut s.weights.map, &address(1)), Some(8));
}
