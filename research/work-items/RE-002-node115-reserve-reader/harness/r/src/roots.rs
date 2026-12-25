//! Roots of the reader tree and optional users. Every optional part is a build device: it only changes what rustc inlines.
use super::*;
use book::*;
use exch::*;
use std::collections::BTreeMap;
use std::hint::black_box;

fn read<'a, T: Deserialize<'a>>(b: &'a [u8]) { let _ = black_box(rmp_serde::from_slice::<T>(b)); }
/// Another caller of the byte visitor of `T`: one element of a byte sequence.
#[inline(never)] fn elem<'a, T: Deserialize<'a>>(x: u8) { let _ = black_box(T::deserialize(de::value::U8Deserializer::<rmp_serde::decode::Error>::new(x))); }
/// A caller that owns the map and drops it.
#[inline(never)] fn owned<K, V>(m: BTreeMap<K, V>) { black_box(&m); }
#[inline(never)] fn iterate<K, V>(m: BTreeMap<K, V>) { for x in m { black_box(x); } }

type GasAuctionOnly = small::GasAuction;

macro_rules! on { ($($f:literal $b:block)*) => { $( #[cfg(feature = $f)] $b )* } }

#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    let x = b[0];
    // the spot clearinghouse's user state
    #[cfg(feature = "r_spot")] on! {
        "r_spot" { read::<L1Map<User, SpotUserState>>(b); }
        "s_self" { read::<SpotUserState>(b); }
        "s_opt" { read::<Option<SpotUserState>>(b); }
        "s_vec" { read::<Vec<SpotUserState>>(b); }
        "s_bal" { read::<L1Map<Token, UserBalance>>(b); }
        "s_vlm" { read::<DailyScaledVlms>(b); }
        "s_vlmopt" { read::<Option<DailyScaledVlms>>(b); }
        "s_raw" { read::<ScaledAndRawVlm>(b); }
        "s_rawopt" { read::<Option<ScaledAndRawVlm>>(b); }
        "s_perp" { read::<L1Map<User, PerpUserState>>(b); }
        "s_walkbal" { iterate::<Token, UserBalance>(black_box(BTreeMap::new())); }
        "s_walkdate" { iterate::<Date, AddCrossScaledVlm>(black_box(BTreeMap::new())); }
        "s_dropbal" { owned::<Token, UserBalance>(black_box(BTreeMap::new())); }
        "s_dropdate" { owned::<Date, AddCrossScaledVlm>(black_box(BTreeMap::new())); }
    }
    // the borrow and lend reserve
    #[cfg(feature = "r_res")] on! {
        "r_res" { read::<L1Map<BoleToken, Reserve>>(b); }
        "v_self" { read::<Reserve>(b); }
        "v_opt" { read::<Option<Reserve>>(b); }
        "v_all" { read::<Reserves>(b); }
        "v_leg" { read::<LegMap<ReserveLegState>>(b); }
        "v_legone" { read::<ReserveLegState>(b); }
        "v_curve" { read::<RateCurve>(b); }
        "v_curveopt" { read::<Option<RateCurve>>(b); }
        "v_nz" { read::<Option<std::num::NonZeroU64>>(b); }
        "v_ltv" { read::<Option<u64>>(b); }
        "v_px" { read::<Option<UsdcPx>>(b); }
        "v_wei" { read::<Vec<Wei>>(b); }
        "v_time" { read::<Option<Time>>(b); }
        "v_elem" { elem::<Reserve>(x); }
        "v_inner" { read::<Option<InnerTime>>(b); }
        "v_innerpair" { read::<(InnerTime, InnerTime)>(b); }
        "v_innermap" { read::<L1Map<InnerTime, InnerTime>>(b); }
        "v_timemap" { read::<L1Map<User, Time>>(b); }
        "v_timepair" { read::<(Time, Time)>(b); }
        "v_guard" { read::<Vec<StakingUserState>>(b); }
    }
    // the perp clearinghouse's user state
    #[cfg(feature = "r_perp")] on! {
        "r_perp" { read::<L1Map<User, PerpUserState>>(b); }
        "t_self" { read::<PerpUserState>(b); }
        "t_opt" { read::<Option<PerpUserState>>(b); }
        "t_pos" { read::<PositionMap>(b); }
        "t_posopt" { read::<Option<PositionMap>>(b); }
        "t_vlm" { read::<DailyScaledVlms>(b); }
        "t_vlmopt" { read::<Option<DailyScaledVlms>>(b); }
        "t_raw" { read::<ScaledAndRawVlm>(b); }
        "t_rawopt" { read::<Option<ScaledAndRawVlm>>(b); }
        "t_time" { read::<Option<Time>>(b); }
        "t_ntli" { read::<Vec<Ntli>>(b); }
        "t_spot" { read::<L1Map<User, SpotUserState>>(b); }
        "t_walkdate" { iterate::<Date, AddCrossScaledVlm>(black_box(BTreeMap::new())); }
        "t_walkpos" { iterate::<Perp, Position>(black_box(BTreeMap::new())); }
        "t_droppos" { owned::<Perp, Position>(black_box(BTreeMap::new())); }
    }
    // pairs over a byte sequence: the key's and the value's byte visitor are inlined when this is their only caller
    on! {
        "p1" { read::<L1Map<Token, Time>>(b); }
        "p1k" { elem::<Token>(x); }
        "p1v" { elem::<Time>(x); }
        "p2" { read::<L1Map<BoleToken, Reserve>>(b); }
        "p2v" { elem::<Reserve>(x); }
        "p3" { read::<L1Map<votes::ReferenceOracleScalar, votes::UnvalidatedReferenceOracleConfigChange>>(b); }
        "p3k" { elem::<votes::ReferenceOracleScalar>(x); }
        "p3v" { elem::<votes::UnvalidatedReferenceOracleConfigChange>(x); }
        "p4" { read::<L1Map<BoleToken, LegMap<UserTokenLegState>>>(b); }
        "p4v" { elem::<LegMap<UserTokenLegState>>(x); }
        "pbole" { elem::<BoleToken>(x); }
        "p5" { read::<L1Map<User, AbstractionCounters>>(b); }
        "p5v" { elem::<AbstractionCounters>(x); }
        "p6" { read::<L1Map<User, Vote>>(b); }
        "p6v" { elem::<Vote>(x); }
        "p7" { read::<GasAuctionOnly>(b); }
        "q8" { read::<L1Map<User, locus::LocusUserState>>(b); }
        "q9" { read::<trackers::PerpMeta>(b); }
        "q10" { read::<L1Map<User, PerpUserState>>(b); }
        "puser" { elem::<User>(x); }
    }
}
