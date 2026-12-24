// SPDX-License-Identifier: MIT
//! Layout projection of the fee tracker, the quote request and the quote. Names are inferred.
use crate::volumes::TokenVolumes;
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::num::NonZeroU32;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
pub struct Rates {
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
pub struct State {
    pub rates: Rates,
    pub staked: f64,
    pub(crate) unused: [u64; 4],
    pub previous: Rates,
    pub trial: Option<NonZeroU32>,
    pub scale: f64,
}

#[repr(C)]
pub struct User {
    pub state: Option<State>,
    pub(crate) unused: [u64; 4],
    pub volumes: TokenVolumes,
    pub(crate) pad: u32,
    pub referrer: Option<Address>,
}

#[repr(C)]
#[derive(Default)]
pub struct Tracker {
    pub(crate) prefix: [u64; 6],
    pub tiers: Vec<(f64, f64)>,
    pub(crate) unused: [u64; 4],
    pub rates: Rates,
    pub rate: f64,
    pub spot_fraction: f64,
    pub(crate) pad: [u64; 3],
    pub users: IndexMap<Address, User>,
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub struct Share(pub [u64; 4]);

#[repr(C)]
#[derive(Clone, Debug, PartialEq)]
pub struct Builder {
    pub shares: Vec<Share>,
    pub amount: u64,
    pub address: Address,
}

#[repr(u8)]
#[derive(Copy, Clone)]
pub enum Pricing {
    Standard,
    Fifth,
    Scaled,
}

#[repr(C)]
pub struct Spot<'a> {
    pub multiplier: Option<f64>,
    pub scale: f64,
    pub settle: bool,
    pub pricing: Pricing,
    pub notional: u64,
    pub builder: Option<&'a Builder>,
    pub user: Address,
    pub cross: bool,
    pub mode: u8,
}

#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct Credit {
    pub amount: u64,
    pub recipient: Address,
}

#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct Quote {
    pub referral: Option<Credit>,
    pub builder: Option<Builder>,
    pub debit: u64,
    pub rebate: u64,
    pub trial: u64,
    pub split: [i64; 2],
}
