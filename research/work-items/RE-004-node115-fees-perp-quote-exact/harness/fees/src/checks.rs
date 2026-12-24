// SPDX-License-Identifier: MIT
use crate::quote::truncate;
use crate::types::*;
use crate::volumes::{TokenVolume, TokenVolumes};
use std::mem::{offset_of, size_of};
use std::num::NonZeroU32;

#[test]
fn layout() {
    assert_eq!(offset_of!(Tracker, users), 0xb0);
    assert_eq!(offset_of!(Tracker, rates), 0x68);
    assert_eq!(offset_of!(Tracker, rate), 0x88);
    assert_eq!(offset_of!(Tracker, tiers), 0x30);
    assert_eq!(offset_of!(User, volumes), 0xa0);
    assert_eq!(offset_of!(User, referrer), 0xc4);
    assert_eq!(size_of::<User>(), 224);
    assert_eq!(offset_of!(State, previous) + 8, 0x50);
    assert_eq!(offset_of!(State, trial) + 8, 0x70);
    assert_eq!(offset_of!(Request, builder), 0x20);
    assert_eq!(offset_of!(Request, user), 0x28);
    assert_eq!(offset_of!(Request, cross), 0x3c);
    assert_eq!(offset_of!(Request, mode), 0x3d);
    assert_eq!(offset_of!(Builder, address), 0x20);
    assert_eq!(offset_of!(Quote, builder), 0x28);
    assert_eq!(offset_of!(Quote, debit), 0x60);
    assert_eq!(offset_of!(Quote, split), 0x78);
    assert_eq!(size_of::<Quote>(), 0x88);
}

fn row(state: Option<State>, referrer: Option<Address>, volume: u64, tree: bool) -> User {
    let mut entries = vec![(0, TokenVolume::new(volume))];
    if volume == u64::MAX {
        entries.push((1, TokenVolume::new(1)));
    }
    let volumes = if tree {
        TokenVolumes::Tree(entries.into_iter().collect())
    } else {
        TokenVolumes::Deque(entries.into())
    };
    User {
        state,
        referrer,
        volumes,
        pad: 0,
        unused: [0; 4],
    }
}

fn lanes(cross: f64, add: f64) -> Rates {
    Rates {
        cross,
        add,
        ..Default::default()
    }
}

fn tracker() -> Tracker {
    Tracker {
        tiers: vec![(0.5, 0.125), (1., 0.25), (2., 0.375)],
        ..Default::default()
    }
}

#[test]
fn archived_quotes() {
    let input = include_str!("../../../../RE-010-node115-netting-fees/quotes.tsv");
    let mut count = 0;
    for text in input.lines() {
        let cells: Vec<_> = text.split_whitespace().collect();
        let n = |i: usize| cells[i].parse::<u64>().unwrap();
        let f = |i: usize| cells[i].parse::<f64>().unwrap();
        let user = Address([n(0) as u8; 20]);
        let other = Address([n(1) as u8; 20]);
        let req = Request {
            user,
            notional: n(2),
            cross: n(4) != 0,
            mode: n(5) as u8,
            multiplier: Some(f(16)),
            reduced: n(17) != 0,
            builder: None,
        };
        let expected = Quote {
            debit: n(18),
            rebate: n(19),
            trial: n(20),
            split: [cells[21].parse().unwrap(), cells[22].parse().unwrap()],
            referral: (n(23) != 0).then(|| Credit {
                recipient: other,
                amount: n(24),
            }),
            builder: None,
        };
        for tree in [false, true] {
            let mut t = tracker();
            t.rates = lanes(f(7), f(8));
            t.rate = f(14);
            t.spot_fraction = f(15);
            let active = (n(6) != 0).then(|| State {
                rates: t.rates,
                previous: lanes(f(9), f(10)),
                trial: NonZeroU32::new((n(6) == 2) as u32),
                staked: f(11),
                scale: f(13),
                ..Default::default()
            });
            t.users
                .insert(user, row(active, (n(1) != 0).then_some(other), n(3), tree));
            if other != user {
                t.users.insert(
                    other,
                    row(
                        Some(State {
                            staked: f(12),
                            ..Default::default()
                        }),
                        None,
                        0,
                        tree,
                    ),
                );
            }
            assert_eq!(t.perp_quote(&req), expected, "{text}");
            count += 1;
        }
    }
    assert_eq!(count, 3072);
}

#[test]
fn builder_priority() {
    let mut t = tracker();
    t.rate = 0.125;
    t.spot_fraction = 0.2;
    let user = Address([6; 20]);
    let refer = Address([7; 20]);
    let owner = Address([8; 20]);
    let order = Builder {
        address: owner,
        shares: vec![Share([3, 5, 8, 13])],
        amount: 10,
    };
    for address in [refer, owner] {
        t.users.insert(
            address,
            row(
                Some(State {
                    staked: 1.,
                    ..Default::default()
                }),
                None,
                0,
                false,
            ),
        );
    }
    let state = State {
        rates: lanes(0.00045, 0.0001),
        staked: 0.5,
        previous: lanes(0.0005, 0.0003),
        trial: NonZeroU32::new(1),
        scale: 1.,
        ..Default::default()
    };
    t.users
        .insert(user, row(Some(state), Some(refer), 0, false));
    let mut req = Request {
        user,
        notional: 10_000_000,
        cross: true,
        mode: 0,
        multiplier: None,
        reduced: false,
        builder: None,
    };
    let no = t.perp_quote(&req);
    assert_eq!(no.referral.unwrap().amount, 492);
    assert_eq!((no.debit, no.trial), (4374, 437));
    assert_eq!(no.split, [0, 3445]);
    req.builder = Some(&order);
    let result = t.perp_quote(&req);
    assert_eq!(result.referral, None);
    assert_eq!(result.split, no.split);
    assert_eq!(result.debit, no.debit + 1000);
    let pay = result.builder.unwrap();
    assert_eq!(pay.amount, 1492);
    assert_ne!(pay.shares.as_ptr(), order.shares.as_ptr());
    req.mode = 1;
    assert_eq!(t.perp_quote(&req).builder.unwrap().amount, 1000);
    req.mode = 0;
    req.notional = 10_000;
    assert_eq!(t.perp_quote(&req).referral.unwrap().amount, 0);
    req.notional = i64::MAX as u64;
    let order = Builder {
        amount: u64::MAX,
        ..order.clone()
    };
    t.users.get_mut(&user).unwrap().state = Some(State {
        rates: lanes(2., 2.),
        trial: NonZeroU32::new(1),
        previous: lanes(4., 4.),
        ..Default::default()
    });
    let huge = Request {
        builder: Some(&order),
        ..req
    };
    assert_eq!(t.perp_quote(&huge).debit, u64::MAX);
    assert!(std::panic::catch_unwind(|| t.perp_quote(&Request {
        notional: 1 << 63,
        ..huge
    }))
    .is_err());
}

#[test]
fn limits() {
    for v in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.0, 0.999] {
        assert_eq!(truncate(v), 0);
    }
    assert_eq!(truncate(-1.9), -1);
    assert_eq!(truncate(f64::MAX), i64::MAX);
    assert_eq!(truncate(f64::MIN), i64::MIN);
}
