//! The payloads with more fields of the same types under other keys.
//!
//! The node's other types use the payloads' field writers too, so there the key stays an argument.
//! With the payloads alone, LLVM would build it into every writer that only one field uses.
#[path = "../main.rs"]
mod payloads;
use node115_alt_trading_action_serialize::{
    outcome::{HintKind, OutcomeSettlement, Template, TemplateInstance},
    payloads::set_global::SetGlobalOracleKindMap,
    types::*,
    unvalidated::*,
    user::{Outcome, Question},
    validator::CSigner,
    vote_global::{MarginMode, MarginTableId, RawMarginTier, Side, Token, User},
};
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::{collections::BTreeSet, hint::black_box, num::NonZeroU64};

macro_rules! rest {
    ($($name:ident $value:ty),*) => {
        #[derive(Serialize)]
        pub struct Rest { $(pub $name: [Two<$value>; 1]),* }
    };
}
#[derive(Serialize)]
pub struct Two<T> {
    pub first: T,
    pub second: T,
}
/// Writes as its field does, under its own name.
#[derive(Serialize)]
pub struct Named<T>(pub T);
rest!(a u64, b u32, c bool, d String, e Option<u64>, f Option<bool>, g Option<String>, h Option<u32>,
      i Text, j DecimalString, k Address, l Option<Address>, m Nonce, n Units, o Index, p Asset, q Option<Text>,
      r Option<DecimalString>, s Hash, t U256, u Cloid, v Epoch, w TokenIndex, x Oid, y u8,
      aa Chain, ab UnvalidatedString, ac Unvalidated<Token>, ad Unvalidated<u64>, ae User, af Signature, ag Option<UnvalidatedString>,
      ah Option<Unvalidated<u64>>, ai Option<Unvalidated<u32>>, aj Option<Side>, ak Side, al BoleOperation, am Unvalidated<Outcome>,
      an Option<Index>, ao Option<Nonce>, ap Option<Unvalidated<DecimalString>>, aq ChainId, ar Decibps, at MarginMode, au CSigner,
      av NonZeroU64, aw Option<NonZeroU64>, ax i64, ay [u8; 32], az Amount, ba Unvalidated<DecimalString>,
      bb Option<User>, bc Unvalidated<Question>, bd Unvalidated<MarginTableId>, be Option<Cloid>, bf Named<L1Map<Address, u64>>, bg Named<L1Map<Hash, Signature>>, bh Named<BTreeSet<Address>>, bi Named<BTreeSet<Asset>>,
      bj Named<L1Map<String, String>>, bk Named<L1Map<Text, Text>>, bl Named<Vec<RawMarginTier>>, bm Named<L1Map<Text, HintKind>>,
      bn Named<BTreeSet<OutcomeSettlement>>, bo Named<Vec<Template>>, bp Named<Vec<TemplateInstance>>, bq Named<Vec<ModifyWire>>,
      br Named<Vec<Cancel>>, bs Named<Vec<CancelByCloid>>, bt Named<Vec<SetGlobalOracleKindMap>>, bu Named<Vec<Signature>>, bv Named<String>, bw Plain<u64>, bx Plain<i64>);

fn json(rest: &Rest) -> serde_json::Result<[Vec<u8>; 2]> {
    Ok([serde_json::to_vec(rest)?, serde_json::to_vec_pretty(rest)?])
}
fn message_pack(rest: &Rest) -> Result<[Vec<u8>; 2], Error> {
    let mut owned = Serializer::new(Vec::new()).with_struct_map();
    rest.serialize(&mut owned)?;
    Ok([rmp_serde::to_vec_named(rest)?, owned.into_inner()])
}
fn main() {
    black_box(json as fn(&_) -> _);
    black_box(message_pack as fn(&_) -> _);
    payloads::main();
}
