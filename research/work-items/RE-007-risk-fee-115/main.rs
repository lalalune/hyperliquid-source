// SPDX-License-Identifier: MIT
//! RE-007 #3916. Perpetual maker/taker sizing rate, #115 0x4487fa0.
//! DEX layout and IndexMap codegen context adapted from RE-007-i3916-resting-fee-rate.
//! The fee calculation is RE-004-fees-perp-quote with the nested pricing request.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use chrono::NaiveDateTime;
use indexmap::IndexMap;
use std::hint::black_box;

mod quote;
use quote::{Address, Builder, StakeTracker};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
enum Mode {
    Reduced = 0,
    One = 1,
    Two = 2,
}

#[derive(Clone, Copy)]
struct Limit {
    value: f64,
    mode: Mode,
}

// The writer admits 0..=2. Represent the reader's byte 3 as None, so the
// synthetic absence fixture never constructs an invalid enum.
#[derive(Clone, Copy)]
struct AssetSetting {
    limit: Option<Limit>,
    until: Option<NaiveDateTime>,
}

impl Default for AssetSetting {
    fn default() -> Self {
        AssetSetting {
            limit: Some(Limit {
                value: 1.0,
                mode: Mode::One,
            }),
            until: None,
        }
    }
}

// Only the two tag tests and the IndexMap layout are used in this projection.
#[repr(C)]
struct PerpDex {
    prefix: [u64; 111],
    deployer: Option<String>,
    gap: [u64; 6],
    settings: IndexMap<u64, AssetSetting>,
    kind: DexKind,
    suffix: [u64; 30],
}

enum DexKind {
    Named(String),
    Fixed,
    ByAsset,
}

struct OrderFee<'a> {
    builder: Option<&'a Builder>,
    asset: u64,
    tracker: &'a StakeTracker,
    user: Address,
    mode: u8,
    cross: bool,
}

struct Pricing {
    multiplier: Option<f64>,
    reduced: bool,
}

struct Request<'a> {
    user: Address,
    notional: u64,
    cross: bool,
    builder: Option<&'a Builder>,
    mode: u8,
    pricing: Pricing,
}

impl PerpDex {
    // The stored limit is value first. Project its mode first at the join
    // between the map default and the fixed DEX price.
    fn asset_limit(&self, asset: u64) -> Option<(Mode, f64)> {
        self.deployer.as_ref()?;
        if matches!(self.kind, DexKind::ByAsset) {
            let limit = self
                .settings
                .get(&asset)
                .copied()
                .unwrap_or_default()
                .limit?;
            Some((limit.mode, limit.value))
        } else {
            Some((Mode::Reduced, 5.0))
        }
    }

    fn pricing(&self, asset: u64) -> Pricing {
        let Some((mode, value)) = self.asset_limit(asset) else {
            return Pricing {
                multiplier: None,
                reduced: false,
            };
        };
        Pricing {
            multiplier: Some(value),
            reduced: mode == Mode::Reduced,
        }
    }

    #[inline(never)]
    fn resting_fee_rate(&self, order: OrderFee) -> f64 {
        let OrderFee {
            cross,
            builder,
            asset,
            mode,
            tracker,
            ..
        } = order;
        let pricing = self.pricing(asset);
        let fees = tracker.perp_quote(&Request {
            user: order.user,
            notional: 1_000_000_000,
            cross,
            builder,
            mode,
            pricing,
        });
        let debit = fees.debit;
        drop(fees);
        debit as f64 / 1e9
    }
}

// Prior packet's independent IndexMap users keep the two shared lookups
// out of line. They are harness code and earn no comparison credit.
include!("map_users.rs");

fn main() {
    map_users();
    quote::fixtures::run();
}
