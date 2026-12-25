// SPDX-License-Identifier: MIT
use crate::quote::truncate;
use crate::types::*;
use crate::volumes::{TokenVolume, TokenVolumes};
use std::mem::{offset_of, size_of};
use std::num::NonZeroU32;

#[test]
fn layout() {
    assert_eq!(offset_of!(Spot, scale), 0x10);
    assert_eq!(offset_of!(Spot, settle), 0x18);
    assert_eq!(offset_of!(Spot, pricing), 0x19);
    assert_eq!(offset_of!(Spot, notional), 0x20);
    assert_eq!(size_of::<Spot>(), 0x48);
    assert_eq!(offset_of!(Tracker, users), 0xb0);
    assert_eq!(offset_of!(Tracker, rates), 0x68);
    assert_eq!(offset_of!(Tracker, rate), 0x88);
    assert_eq!(offset_of!(Tracker, tiers), 0x30);
    assert_eq!(offset_of!(User, volumes), 0xa0);
    assert_eq!(offset_of!(User, referrer), 0xc4);
    assert_eq!(size_of::<User>(), 224);
    assert_eq!(offset_of!(State, previous) + 8, 0x50);
    assert_eq!(offset_of!(State, trial) + 8, 0x70);
    assert_eq!(offset_of!(Spot, builder), 0x28);
    assert_eq!(offset_of!(Spot, user), 0x30);
    assert_eq!(offset_of!(Spot, cross), 0x44);
    assert_eq!(offset_of!(Spot, mode), 0x45);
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

fn lanes(spot_cross: f64, spot_add: f64) -> Rates {
    Rates {
        spot_cross,
        spot_add,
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
fn spot_quotes() {
    let input = include_str!("../../../../RE-004-fees-spot-quote/fixtures.tsv");
    let mut count = 0;
    for text in input.lines() {
        let cells: Vec<_> = text.split_whitespace().collect();
        let n = |i: usize| cells[i].parse::<u64>().unwrap();
        let f = |i: usize| cells[i].parse::<f64>().unwrap();
        let user = Address([n(0) as u8; 20]);
        let other = Address([n(1) as u8; 20]);
        let order = |i| {
            (cells[i] != "-1").then(|| Builder {
                address: other,
                amount: n(i),
                shares: Vec::new(),
            })
        };
        let builder = order(21);
        let req = || Spot {
            user,
            notional: n(2),
            cross: n(4) != 0,
            mode: n(5) as u8,
            multiplier: (n(20) == 1).then(|| f(16)),
            settle: n(17) != 0,
            pricing: [Pricing::Standard, Pricing::Fifth, Pricing::Scaled][n(18) as usize],
            scale: f(19),
            builder: builder.as_ref(),
        };
        let expected = Quote {
            debit: n(22),
            rebate: n(23),
            trial: n(24),
            split: [cells[25].parse().unwrap(), cells[26].parse().unwrap()],
            referral: (n(27) != 0).then(|| Credit {
                recipient: other,
                amount: n(28),
            }),
            builder: order(29),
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
            assert_eq!(t.settle(req()), expected, "{text}");
            count += 1;
        }
    }
    assert_eq!(count, 3072);
}

#[test]
fn shares_and_prior_rate() {
    let mut t = tracker();
    let user = Address([4; 20]);
    let order = Builder {
        shares: vec![Share([1, 2, 3, 4])],
        amount: 10,
        address: Address([9; 20]),
    };
    t.users.insert(
        user,
        row(
            Some(State {
                rates: lanes(0., 0.125),
                previous: lanes(0., 0.25),
                trial: NonZeroU32::new(1),
                ..Default::default()
            }),
            None,
            0,
            false,
        ),
    );
    let quote = |settle, notional| {
        t.settle(Spot {
            user,
            notional,
            pricing: Pricing::Fifth,
            settle,
            mode: 1,
            cross: false,
            builder: Some(&order),
            multiplier: None,
            scale: 0.,
        })
    };
    let plain = quote(false, 100_000);
    assert_eq!(plain.split, [0, 5000]);
    assert_eq!((plain.debit, plain.trial, plain.builder), (5000, 0, None));
    let actual = quote(true, 100_000);
    assert_eq!(actual.split, [0, 2500]);
    assert_eq!((actual.debit, actual.trial), (5010, 2500));
    let copied = actual.builder.unwrap();
    assert_eq!(copied, order);
    assert_ne!(copied.shares.as_ptr(), order.shares.as_ptr());
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| quote(true, 1 << 63))).is_err()
    );
}

/// Without settling, the two exits agree with the callers' view: no payment, no trial charge.
#[test]
fn preview() {
    let mut t = tracker();
    let user = Address([4; 20]);
    let state = State {
        rates: lanes(0.125, 0.),
        ..Default::default()
    };
    t.users
        .insert(user, row(Some(state), Some(Address([5; 20])), 0, false));
    let quote = t.preview(Some(0.5), 1000, user, 0);
    assert_eq!((quote.debit, quote.rebate, quote.trial), (187, 0, 0));
    assert_eq!(quote.split, [62, 125]);
    assert_eq!((quote.referral, quote.builder), (None, None));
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
