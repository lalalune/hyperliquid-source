// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::exch::UserTokenLegState;
use serde::Deserialize;

#[cfg(not(control))]
#[derive(Deserialize)]
pub struct Pair<T>(pub [T; 2]);

#[cfg(control)]
pub type Pair<T> = [T; 2];

#[derive(Deserialize)]
pub struct LegMap<T>(pub Pair<T>);
pub type Legs = LegMap<UserTokenLegState>;

pub fn read(bytes: &[u8]) -> Result<Legs, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}

pub type ReserveLegs = LegMap<alt_state_decode::exch::ReserveLegState>;

pub fn read_reserve(bytes: &[u8]) -> Result<ReserveLegs, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}
