//! The parts of the state that are written, each behind a name: `j_*` and `n_*` as indented JSON (`PrettyFormatter`), `o_*` as compact JSON,
//! all into a `Vec<u8>`. Which parts exist decides what is inlined; the build of cases.json names the parts it uses.
use super::*;
use exch::SeqMap;
use serde_json::{Error, ser::{CompactFormatter, PrettyFormatter}};
use std::hint::black_box;

#[inline(never)]
fn named<T: Serialize>(x: &T) -> Result<Vec<u8>, Error> { let mut v = Vec::with_capacity(128); x.serialize(&mut serde_json::Serializer::with_formatter(&mut v, PrettyFormatter::new()))?; Ok(v) }
#[inline(never)]
fn owned<T: Serialize>(x: &T, v: &mut Vec<u8>) -> Result<(), Error> { x.serialize(&mut serde_json::Serializer::with_formatter(v, CompactFormatter)) }

/// Actions with an account mode under another key.
#[derive(Ser)] pub struct UserSetAbstraction { pub user: User, pub abstraction: full::Abstraction, pub nonce: u64 }
#[derive(Ser)] pub struct AgentSetAbstraction { pub abstraction: full::Abstraction, pub a: u64 }

/// Further users of field writers.
#[derive(Ser)] pub struct Bools { pub a: u64, pub f1: bool, pub f2: bool, pub f3: bool, pub f4: bool, pub f5: bool, pub f6: bool }
#[derive(Ser)] pub struct Fees { pub a: u64, pub g1: UsdcNtl, pub g2: UsdcNtl, pub g3: UsdcNtl, pub g4: UsdcNtl, pub g5: UsdcNtl, pub g6: UsdcNtl }
#[derive(Ser)] pub struct Scales { pub a: u64, #[serde(rename = "usdc_ntl_scale")] pub s1: oracle_hip3::UsdcNtlScale, #[serde(rename = "usdc_ntl_scale")] pub s2: oracle_hip3::UsdcNtlScale, #[serde(rename = "usdc_ntl_scale")] pub s3: oracle_hip3::UsdcNtlScale }

use book::{CoreRow, OrderKind, PerpMarket, RateRow};
/// The same optional rate in the module of the roots.
#[derive(Ser)] pub struct RateRow2 { pub oid: Oid, pub a: u64, #[serde(skip_serializing_if = "is_default")] pub rate: Option<u32>, #[serde(skip_serializing_if = "is_default")] pub other: Option<u32>, pub e: u64 }

pub fn run() {
    #[cfg(j_user)] black_box(named::<book::PerpUserState> as fn(&book::PerpUserState) -> _);
    #[cfg(j_users)] black_box(named::<SeqMap<User, book::PerpUserState>> as fn(&SeqMap<User, book::PerpUserState>) -> _);
    #[cfg(j_vusers)] black_box(named::<Vec<book::PerpUserState>> as fn(&Vec<book::PerpUserState>) -> _);
    #[cfg(j_spot)] black_box(named::<SeqMap<User, book::SpotUserState>> as fn(&SeqMap<User, book::SpotUserState>) -> _);
    #[cfg(j_fee)] black_box(named::<SeqMap<User, book::FeeUserState>> as fn(&SeqMap<User, book::FeeUserState>) -> _);
    #[cfg(j_vlm)] black_box(named::<Vec<exch::ScaledVlm>> as fn(&Vec<exch::ScaledVlm>) -> _);
    #[cfg(j_ntli)] black_box(named::<Vec<Ntli>> as fn(&Vec<Ntli>) -> _);
    #[cfg(j_time)] black_box(named::<Vec<Time>> as fn(&Vec<Time>) -> _);
    #[cfg(j_row)] black_box(named::<Vec<book::UserRow>> as fn(&Vec<book::UserRow>) -> _);
    #[cfg(j_signed)] black_box(named::<Vec<book::SignedRow>> as fn(&Vec<book::SignedRow>) -> _);
    #[cfg(j_i64)] black_box(named::<Vec<i64>> as fn(&Vec<i64>) -> _);
    #[cfg(j_daily)] black_box(named::<Vec<book::DailyScaledVlms>> as fn(&Vec<book::DailyScaledVlms>) -> _);
    #[cfg(j_posmap)] black_box(named::<Vec<book::PositionMap>> as fn(&Vec<book::PositionMap>) -> _);
    #[cfg(j_raw)] black_box(named::<Vec<book::ScaledAndRawVlm>> as fn(&Vec<book::ScaledAndRawVlm>) -> _);
    #[cfg(p_row)] black_box(owned::<Vec<book::UserRow>> as fn(&Vec<book::UserRow>, &mut _) -> _);
    #[cfg(p_signed)] black_box(owned::<Vec<book::SignedRow>> as fn(&Vec<book::SignedRow>, &mut _) -> _);
    #[cfg(o_rate)] black_box(owned::<Vec<RateRow>> as fn(&Vec<RateRow>, &mut _) -> _);
    #[cfg(n_rate)] black_box(named::<Vec<RateRow>> as fn(&Vec<RateRow>) -> _);
    #[cfg(o_rate2)] black_box(owned::<Vec<RateRow2>> as fn(&Vec<RateRow2>, &mut _) -> _);
    #[cfg(o_core)] black_box(owned::<Vec<CoreRow<PerpMarket>>> as fn(&Vec<CoreRow<PerpMarket>>, &mut _) -> _);
    #[cfg(n_core)] black_box(named::<Vec<CoreRow<PerpMarket>>> as fn(&Vec<CoreRow<PerpMarket>>) -> _);
    #[cfg(all(cloidmod, w_cloid))] cloid::heavy(black_box(1));
    #[cfg(w_hash)] <H128 as Weight>::heavy(black_box(1));
    #[cfg(all(coremod, w_core))] order_core::heavy(black_box(1));
    #[cfg(n_kind)] black_box(named::<OrderKind> as fn(&OrderKind) -> _);
    #[cfg(n_kinds)] black_box(named::<Vec<OrderKind>> as fn(&Vec<OrderKind>) -> _);
    #[cfg(o_kinds)] black_box(owned::<Vec<OrderKind>> as fn(&Vec<OrderKind>, &mut _) -> _);
    #[cfg(all(tifmod, w_tif))] tif::heavy(black_box(1));
    #[cfg(o_tifs)] black_box(owned::<Vec<book::Tif>> as fn(&Vec<book::Tif>, &mut _) -> _);
    #[cfg(n_tifs)] black_box(named::<Vec<book::Tif>> as fn(&Vec<book::Tif>) -> _);
    #[cfg(w_book)] book::heavy(black_box(1));
    #[cfg(w_exch)] exch::heavy(black_box(1));
    #[cfg(w_small)] small::heavy(black_box(1));
    #[cfg(w_positions)] positions::heavy(black_box(1));
    #[cfg(w_trackers)] trackers::heavy(black_box(1));
    #[cfg(w_def)] defaults::heavy(black_box(1));
    #[cfg(all(sidemod, w_side))] side::heavy(black_box(1));
    #[cfg(o_ptwap)] black_box(owned::<book::TwapTracker<book::PerpMarket>> as fn(&book::TwapTracker<book::PerpMarket>, &mut _) -> _);
    #[cfg(n_ptwap)] black_box(named::<book::TwapTracker<book::PerpMarket>> as fn(&book::TwapTracker<book::PerpMarket>) -> _);
    #[cfg(o_cls)] black_box(owned::<full::Clearinghouses> as fn(&full::Clearinghouses, &mut _) -> _);
    #[cfg(o_bools)] black_box(owned::<Bools> as fn(&Bools, &mut _) -> _);
    #[cfg(o_fees)] black_box(owned::<Fees> as fn(&Fees, &mut _) -> _);
    #[cfg(o_scales)] black_box(owned::<Scales> as fn(&Scales, &mut _) -> _);
    #[cfg(n_ust)] black_box(named::<SeqMap<User, full::ActionUserState>> as fn(&SeqMap<User, full::ActionUserState>) -> _);
    #[cfg(n_abs)] black_box(named::<UserSetAbstraction> as fn(&UserSetAbstraction) -> _);
    #[cfg(n_abs2)] black_box(named::<AgentSetAbstraction> as fn(&AgentSetAbstraction) -> _);
    #[cfg(n_spot)] black_box(named::<spot::SpotClearinghouse> as fn(&spot::SpotClearinghouse) -> _);
    #[cfg(n_perp)] black_box(named::<oracle_hip3::Clearinghouse> as fn(&oracle_hip3::Clearinghouse) -> _);
    #[cfg(n_fee)] black_box(named::<trackers::FeeTracker> as fn(&trackers::FeeTracker) -> _);
    #[cfg(n_cstk)] black_box(named::<CStaking> as fn(&CStaking) -> _);
    #[cfg(n_link)] black_box(named::<full::StakingLinkTracker> as fn(&full::StakingLinkTracker) -> _);
    #[cfg(n_pbook)] black_box(named::<book::Books<book::PerpMarket>> as fn(&book::Books<book::PerpMarket>) -> _);
    #[cfg(n_sbook)] black_box(named::<book::Books<book::SpotMarket>> as fn(&book::Books<book::SpotMarket>) -> _);
    #[cfg(n_locus)] black_box(named::<full::Locus> as fn(&full::Locus) -> _);
    #[cfg(n_bridge)] black_box(named::<bridge::Bridge2> as fn(&bridge::Bridge2) -> _);
    #[cfg(n_msc)] black_box(named::<spot::ExchangeMisc> as fn(&spot::ExchangeMisc) -> _);
    #[cfg(n_evm)] black_box(named::<full::HyperEvm> as fn(&full::HyperEvm) -> _);
    #[cfg(n_dex)] black_box(named::<trackers::PerpDex> as fn(&trackers::PerpDex) -> _);
    #[cfg(n_twap)] black_box(named::<book::TwapTracker<book::SpotMarket>> as fn(&book::TwapTracker<book::SpotMarket>) -> _);
    #[cfg(n_vault)] black_box(named::<L1Map<User, trackers::Vault>> as fn(&L1Map<User, trackers::Vault>) -> _);
    #[cfg(n_agent)] black_box(named::<trackers::AgentTracker> as fn(&trackers::AgentTracker) -> _);
    #[cfg(n_stk)] black_box(named::<staking::Staking> as fn(&staking::Staking) -> _);
    #[cfg(n_vtg)] black_box(named::<votes::VoteGlobalAction> as fn(&votes::VoteGlobalAction) -> _);
    #[cfg(o_ust)] black_box(owned::<SeqMap<User, full::ActionUserState>> as fn(&SeqMap<User, full::ActionUserState>, &mut _) -> _);
    #[cfg(o_abs)] black_box(owned::<UserSetAbstraction> as fn(&UserSetAbstraction, &mut _) -> _);
    #[cfg(o_spot)] black_box(owned::<spot::SpotClearinghouse> as fn(&spot::SpotClearinghouse, &mut _) -> _);
    #[cfg(o_perp)] black_box(owned::<oracle_hip3::Clearinghouse> as fn(&oracle_hip3::Clearinghouse, &mut _) -> _);
    #[cfg(o_fee)] black_box(owned::<trackers::FeeTracker> as fn(&trackers::FeeTracker, &mut _) -> _);
    #[cfg(o_cstk)] black_box(owned::<CStaking> as fn(&CStaking, &mut _) -> _);
    #[cfg(o_link)] black_box(owned::<full::StakingLinkTracker> as fn(&full::StakingLinkTracker, &mut _) -> _);
    #[cfg(o_pbook)] black_box(owned::<book::Books<book::PerpMarket>> as fn(&book::Books<book::PerpMarket>, &mut _) -> _);
    #[cfg(o_sbook)] black_box(owned::<book::Books<book::SpotMarket>> as fn(&book::Books<book::SpotMarket>, &mut _) -> _);
    #[cfg(o_locus)] black_box(owned::<full::Locus> as fn(&full::Locus, &mut _) -> _);
    #[cfg(o_bridge)] black_box(owned::<bridge::Bridge2> as fn(&bridge::Bridge2, &mut _) -> _);
    #[cfg(o_msc)] black_box(owned::<spot::ExchangeMisc> as fn(&spot::ExchangeMisc, &mut _) -> _);
    #[cfg(o_evm)] black_box(owned::<full::HyperEvm> as fn(&full::HyperEvm, &mut _) -> _);
    #[cfg(o_dex)] black_box(owned::<trackers::PerpDex> as fn(&trackers::PerpDex, &mut _) -> _);
    #[cfg(o_twap)] black_box(owned::<book::TwapTracker<book::SpotMarket>> as fn(&book::TwapTracker<book::SpotMarket>, &mut _) -> _);
    #[cfg(o_vault)] black_box(owned::<L1Map<User, trackers::Vault>> as fn(&L1Map<User, trackers::Vault>, &mut _) -> _);
    #[cfg(o_agent)] black_box(owned::<trackers::AgentTracker> as fn(&trackers::AgentTracker, &mut _) -> _);
    #[cfg(o_stk)] black_box(owned::<staking::Staking> as fn(&staking::Staking, &mut _) -> _);
    #[cfg(o_vtg)] black_box(owned::<votes::VoteGlobalAction> as fn(&votes::VoteGlobalAction, &mut _) -> _);
    #[cfg(o_susers)] black_box(owned::<SeqMap<User, book::SpotUserState>> as fn(&SeqMap<User, book::SpotUserState>, &mut _) -> _);
    #[cfg(o_pusers)] black_box(owned::<SeqMap<User, book::PerpUserState>> as fn(&SeqMap<User, book::PerpUserState>, &mut _) -> _);
    #[cfg(o_fusers)] black_box(owned::<SeqMap<User, book::FeeUserState>> as fn(&SeqMap<User, book::FeeUserState>, &mut _) -> _);
    #[cfg(o_props)] black_box(owned::<L1Map<User, Proposal>> as fn(&L1Map<User, Proposal>, &mut _) -> _);
}
