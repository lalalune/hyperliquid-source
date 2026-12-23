//! Instantiates each record writer for `to_vec_named`, an owned MessagePack buffer and serde_json.
mod l1_map;
mod types;
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::{collections::BTreeMap, hint::black_box};
use types::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Several uses keep a record's writer a function of its own, as in the target.
#[derive(Serialize)]
pub struct Uses<T> {
    pub first: T,
    pub second: T,
    pub third: T,
    pub fourth: T,
    pub fifth: T,
    pub sixth: Vec<T>,
}
#[derive(Serialize)]
pub struct User(pub H160);
#[derive(Serialize)]
pub struct Signer(pub H160);
#[derive(Serialize)]
pub struct Date(pub NaiveDateTime);
/// Other keys for the same field types, so the field writers keep their key argument.
#[derive(Serialize)]
pub struct Others {
    pub a: User,
    pub b: Signer,
    pub c: Date,
    pub d: H160,
    pub e: NaiveDateTime,
    pub f: f64,
    pub g: bool,
}
#[derive(Serialize)]
pub struct MoreOthers {
    pub zz: f64,
    pub yy: bool,
    pub xx: User,
    pub ww: Date,
    pub vv: GovCategory,
    pub quorum: u64,
}

macro_rules! writers {
    ($($name:ident $value:ty),* $(,)?) => {
        $(pub mod $name {
            use super::*;
            #[inline(never)]
            pub fn named(value: &$value) -> Result<Vec<u8>, Error> {
                rmp_serde::to_vec_named(value)
            }
            #[inline(never)]
            pub fn owned(value: &$value) -> Result<Vec<u8>, Error> {
                let mut serializer = Serializer::new(Vec::new()).with_struct_map();
                value.serialize(&mut serializer)?;
                Ok(serializer.into_inner())
            }
            #[inline(never)]
            pub fn json(value: &$value) -> serde_json::Result<[Vec<u8>; 2]> {
                Ok([serde_json::to_vec(value)?, serde_json::to_vec_pretty(value)?])
            }
        })*
        fn main() {
            $(
                black_box($name::named as fn(&_) -> _);
                black_box($name::owned as fn(&_) -> _);
                black_box($name::json as fn(&_) -> _);
            )*
        }
    };
}
writers! {
    wei_nonce Uses<WeiNonce>,
    validator_stakes Uses<CValidatorStakes>,
    total_delegated Uses<CValidatorTotalDelegated>,
    vote_stakes Uses<L1VoteStakes>,
    pending_withdrawals Uses<PendingWithdrawals>,
    choice_weight Uses<VoteChoiceWeight>,
    stake Uses<Stake>,
    delegation Uses<Delegation>,
    withdrawal Uses<Withdrawal>,
    sparse_bl Uses<SparseBl>,
    pair_sn Uses<PairSn>,
    profile Uses<ValidatorProfile>,
    proposal Uses<Proposal>,
    votes_only Uses<VotesOnly>,
    others Uses<Others>,
    more_others Uses<MoreOthers>,
    numbers Uses<BTreeMap<u64, Option<u64>>>,
}
