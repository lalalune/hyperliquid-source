//! MessagePack readers of state maps with 20-byte user keys, compiled as a library. The row vector comes from the length-hint helper of
//! crate `state_map_b`.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
use family_b::{book::{Level, PerpMarket, SpotMarket}, exch::Spot, misc::Range, trackers::VaultUserState, votes::{MarginTableId, ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange, UnvalidatedString}, User};
use serde::Deserialize;
use state_map_b::L1Map;
use std::hint::black_box;
use std::num::NonZeroI64;
mod user;
use user::{CurrentState, SizedMarket};
type Perp = CurrentState<SizedMarket<PerpMarket>>;
type SpotS = CurrentState<SizedMarket<SpotMarket>>;

fn read<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(bytes: &'a [u8]) {
    // Without the drop of the map the unit has no drop of a value alone, only the drop of a whole row.
    #[cfg(feature = "fg")] std::mem::forget(black_box(rmp_serde::from_slice::<L1Map<K, V>>(bytes)));
    #[cfg(not(feature = "fg"))] { let _ = black_box(rmp_serde::from_slice::<L1Map<K, V>>(bytes)); }
}
pub fn run(b: &[u8]) {
    #[cfg(feature = "vault")] read::<User, VaultUserState>(b);
    #[cfg(feature = "perp")] read::<User, Perp>(b);
    #[cfg(feature = "spot")] read::<User, SpotS>(b);
    #[cfg(feature = "lev")] read::<NonZeroI64, Level<SpotMarket>>(b);
    #[cfg(feature = "opt")] { read::<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange>(b); read::<Spot, Option<Range>>(b); }
    #[cfg(feature = "x0")] read::<UnvalidatedString, u64>(b);
    #[cfg(feature = "x1")] read::<User, u64>(b);
    #[cfg(feature = "x2")] read::<u64, User>(b);
    #[cfg(feature = "x3")] read::<User, family_b::exch::ReferrerState>(b);
    #[cfg(feature = "x4")] read::<u64, Vec<u64>>(b);
    #[cfg(feature = "x5")] read::<User, Vec<User>>(b);
    #[cfg(feature = "v1")] { let _ = black_box(rmp_serde::from_slice::<VaultUserState>(b)); let _ = black_box(rmp_serde::from_slice::<Vec<VaultUserState>>(b)); }
    #[cfg(feature = "v2")] { let _ = black_box(rmp_serde::from_slice::<User>(b)); let _ = black_box(rmp_serde::from_slice::<Vec<(User, User)>>(b)); }
    #[cfg(feature = "v3")] { let _ = black_box(rmp_serde::from_slice::<Perp>(b)); let _ = black_box(rmp_serde::from_slice::<Vec<Perp>>(b)); }
    #[cfg(feature = "v4")] { let _ = black_box(rmp_serde::from_slice::<SpotS>(b)); let _ = black_box(rmp_serde::from_slice::<Vec<SpotS>>(b)); }
    #[cfg(feature = "c1")] { Perp::keep(); SpotS::keep(); }
    #[cfg(feature = "c2")] { black_box(Perp::keep_into as *const ()); black_box(SpotS::keep_into as *const ()); }
    #[cfg(feature = "d1")] { drop(black_box(Vec::<(User, Perp)>::new())); drop(black_box(Vec::<(User, SpotS)>::new())); }
    #[cfg(feature = "d2")] { black_box(std::ptr::drop_in_place::<(User, Perp)> as *const ()); black_box(std::ptr::drop_in_place::<(User, SpotS)> as *const ()); }
    #[cfg(feature = "d3")] { black_box(std::ptr::drop_in_place::<rmp_serde::decode::Error> as *const ()); black_box(std::ptr::drop_in_place::<std::io::Error> as *const ()); }
    #[cfg(any(feature = "f0", feature = "f1", feature = "f2", feature = "f3", feature = "f4", feature = "f5", feature = "g0", feature = "g1"))]
    fill::run(b.len() as u64);
}
#[cfg(any(feature = "f0", feature = "f1", feature = "f2", feature = "f3", feature = "f4", feature = "f5", feature = "g0", feature = "g1"))]
mod fill;
