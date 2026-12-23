// SPDX-License-Identifier: MIT
//! Drive the exact release function with RE-010's synthetic tracking rows.
use super::{referral_volume::TokenVolume, *};
use crate::{AssetSetting, DexKind, Limit, Mode, OrderFee, PerpDex, Pricing};
use std::hint::black_box;
use std::io::{self, BufRead};
use std::mem::{offset_of, size_of};

fn row(state: Option<State>, referrer: Option<Address>, volume: u64) -> StakeUser {
    let mut entries = vec![(0, TokenVolume::new(volume))];
    if volume == u64::MAX {
        entries.push((1, TokenVolume::new(1)));
    }
    StakeUser {
        state,
        unused: [0; 4],
        volumes: TokenVolumes::Deque(entries.into()),
        pad: 0,
        referrer,
    }
}

fn setting(tag: i128, value: f64) -> AssetSetting {
    let limit = match tag {
        0 => Some(Limit {
            mode: Mode::Reduced,
            value,
        }),
        1 => Some(Limit {
            mode: Mode::One,
            value,
        }),
        2 => Some(Limit {
            mode: Mode::Two,
            value,
        }),
        3 => None,
        _ => panic!("invalid scale mode"),
    };
    AssetSetting { limit, until: None }
}

pub(crate) fn run() {
    assert_eq!(size_of::<PerpDex>(), 0x510);
    assert_eq!(offset_of!(PerpDex, deployer), 0x378);
    assert_eq!(offset_of!(PerpDex, settings), 0x3c0);
    assert_eq!(offset_of!(PerpDex, kind), 0x408);
    assert_eq!(size_of::<AssetSetting>(), 0x20);
    assert_eq!(offset_of!(AssetSetting, limit), 0);
    assert_eq!(offset_of!(Limit, mode), 8);
    assert_eq!(offset_of!(OrderFee, builder), 0);
    assert_eq!(offset_of!(OrderFee, asset), 8);
    assert_eq!(offset_of!(OrderFee, tracker), 0x10);
    assert_eq!(offset_of!(OrderFee, user), 0x18);
    assert_eq!(offset_of!(OrderFee, mode), 0x2c);
    assert_eq!(offset_of!(OrderFee, cross), 0x2d);
    assert_eq!(size_of::<Request>(), 0x40);
    assert_eq!(offset_of!(Request, pricing), 0);
    assert_eq!(offset_of!(Pricing, reduced), 0x10);
    assert_eq!(offset_of!(Request, notional), 0x18);
    assert_eq!(offset_of!(Request, builder), 0x20);
    assert_eq!(offset_of!(Request, user), 0x28);
    assert_eq!(offset_of!(Request, cross), 0x3c);
    assert_eq!(offset_of!(Request, mode), 0x3d);
    assert_eq!(size_of::<Quote>(), 0x88);
    assert_eq!(offset_of!(Quote, builder), 0x28);
    assert_eq!(offset_of!(Quote, debit), 0x60);
    assert_eq!(offset_of!(Quote, rebate), 0x68);

    let rate: fn(&PerpDex, OrderFee) -> f64 = black_box(PerpDex::resting_fee_rate);
    for line in io::stdin().lock().lines() {
        let [key, user, cross, _side, taker, maker, old_taker, old_maker, custom,
             referred, volume, discount, level, tag, scalar, fee, shares, mode]: [i128; 18] =
            line.unwrap().split_whitespace().map(|s| s.parse().unwrap())
                .collect::<Vec<_>>().try_into().unwrap();
        let f = |n: i128| f64::from_bits(n as u64);
        let asset = key as u64;
        let user = Address([user as u8; 20]);
        let mut tracker = StakeTracker {
            rates: [f(taker), f(maker), 0., 0.],
            tiers: vec![(0.5, 0.125), (1., 0.25), (2., 0.375)],
            rate: f(discount),
            spot_fraction: 0.2,
            ..Default::default()
        };
        let state = (custom != 0).then_some(State {
            rates: tracker.rates,
            previous: [f(old_taker), f(old_maker), 0., 0.],
            trial: NonZeroU32::new((custom == 2) as u32),
            scale: 1.,
            staked: f(level),
            ..Default::default()
        });
        tracker.users.insert(
            user,
            row(
                state,
                (referred != 0).then_some(Address([7; 20])),
                volume as u64,
            ),
        );
        for n in [7, 8] {
            let other = State {
                staked: 1.,
                ..Default::default()
            };
            tracker
                .users
                .insert(Address([n; 20]), row(Some(other), None, 0));
        }
        let builder = (fee >= 0).then(|| Builder {
            address: Address([8; 20]),
            amount: fee as u64,
            shares: vec![[0; 4]; shares as usize],
        });
        let order = || OrderFee {
            asset,
            user,
            tracker: &tracker,
            builder: builder.as_ref(),
            mode: mode as u8,
            cross: cross != 0,
        };
        let mut dex = PerpDex {
            prefix: [0; 111],
            gap: [0; 6],
            suffix: [0; 30],
            deployer: (tag != -1).then(String::new),
            kind: if tag == -2 {
                DexKind::Fixed
            } else {
                DexKind::ByAsset
            },
            settings: IndexMap::new(),
        };
        if tag >= 0 {
            dex.settings.insert(asset, setting(tag, f(scalar)));
        }
        let bits = rate(&dex, order()).to_bits();
        // Capture the debit separately without instrumenting the compiled caller.
        let debit = tracker
            .perp_quote(&Request {
                user,
                notional: 1_000_000_000,
                cross: cross != 0,
                builder: builder.as_ref(),
                mode: mode as u8,
                pricing: dex.pricing(asset),
            })
            .debit;
        assert_eq!(bits, (debit as f64 / 1e9).to_bits());
        println!("{debit} {bits}");

        // A singleton non-match and both map orderings must still select
        // the same scale or default. These extra checks are Rust-only.
        dex.settings.insert(asset ^ 1, setting(0, 17.0));
        assert_eq!(rate(&dex, order()).to_bits(), bits);
        dex.settings.insert(asset ^ 2, setting(1, 19.0));
        dex.settings.reverse();
        assert_eq!(rate(&dex, order()).to_bits(), bits);
    }
}
