//! Structs whose JSON reader is at the #115 address in the module name.
use crate::stand_ins::*;
use indexmap::IndexMap;
use serde::Deserialize;
use small_map::SmallMap;
use std::collections::{BTreeSet, VecDeque};

pub type Address = [u8; 20];
/// Size and alignment of an ECDSA signature: two 256-bit numbers and a byte.
pub struct Signature(pub [u64; 8], pub u8);
pub enum Quorum { Reached, Not }
/// The two maps of a tracked value, by voter.
pub struct Voters<A, B, S>(pub SmallMap<A, S>, pub SmallMap<B, S>);
pub struct OrEmpty<K, V>(pub SmallMap<K, V>);
impl<K, V> Default for OrEmpty<K, V> { fn default() -> Self { OrEmpty(SmallMap::Small(Default::default())) } }

pub mod at_4029300 {
    use super::*;
    pub struct RateTracker { pub a: Option<f64>, pub m: SmallMap<u64, [u64; 5]>, pub b: [u64; 2] }
    #[derive(Deserialize)]
    pub struct ValidatorL1StreamTracker {
        pub risk_free_rate: Read<RateTracker, 0x40d4800>,
    }
}
pub mod at_401ad80 {
    use super::*;
    #[derive(Deserialize)]
    pub struct PositionMap {
        #[serde(default, alias = "perp_to_position")] pub p: Read<OrEmpty<u64, [u64; 8]>, 0x3c71180>,
        #[serde(default, alias = "n_open_positions")] pub n: usize,
    }
}
pub mod at_40c8780 {
    use super::*;
    #[derive(Deserialize)]
    pub struct StakingLinkTracker {
        #[serde(default)] pub user_to_staking_link2: Read<OrEmpty<Address, [u8; 21]>, 0x3caa540>,
    }
}
pub mod at_4038740 {
    use super::*;
    #[derive(Deserialize)]
    pub struct Mempool {
        pub address_to_txs: Read<SmallMap<Address, Vec<Dropped<0x160>>>, 0x3c8dd60>,
        pub len: usize,
    }
}
pub mod at_401a090 {
    use super::*;
    #[derive(Deserialize)]
    pub struct UserData {
        #[serde(default)] pub a: Read<IndexMap<u64, [u64; 7]>, 0x3fcdd60>,
        #[serde(default)] pub e: Read<u64, 0x46a6d80>,
    }
}
pub mod at_3fda730 {
    use super::*;
    #[derive(Deserialize)]
    pub struct OpenOrderTracker {
        pub user_to_data: Read<IndexMap<Address, (IndexMap<u64, [u64; 7]>, u64)>, 0x3fd0980>,
    }
}

/// Generic structs. Their instances share the reader of field names, which is why #115 has it
/// as a function of its own. AT is the address of the instance.
#[derive(Deserialize)]
pub struct HashHardQuorum<H, const A: u32, const B: u32, const AT: u32> {
    pub h: New<H>,
    pub a: Read<SmallMap<Address, Signature>, A>,
    pub b: Read<SmallMap<Address, Signature>, B>,
}
#[derive(Deserialize)]
#[serde(bound(deserialize = ""))]
pub struct UniqueKeyState<S, const Q: u32, const V: u32, const AT: u32> {
    pub qst: Read<Quorum, Q>,
    pub vts: Read<SmallMap<(), S>, V>,
}
#[derive(Deserialize)]
#[serde(bound(deserialize = ""))]
pub struct ValueState<A, B, S, const V: u32, const H: u32, const AT: u32> {
    pub vks: Read<SmallMap<B, S>, V>,
    pub hvs: Read<SmallMap<A, S>, H>,
}
type Key = [u8; 32];

#[derive(Deserialize)]
#[serde(bound(deserialize = ""))]
pub struct UniqueKeyStateB<S, const Q: u32, const V: u32, const AT: u32> {
    pub qst: Read<bool, Q>,
    pub vts: Read<SmallMap<(), S>, V>,
}
pub enum QV<T> { Q(T), N }
#[derive(Deserialize)]
#[serde(bound(deserialize = "V: Deserialize<'de>"))]
pub struct UniqueKeyStateC<V, S, const Q: u32, const W: u32, const AT: u32> {
    pub qst: Read<QV<V>, Q>,
    pub vts: Read<SmallMap<V, S>, W>,
}
#[derive(Deserialize)]
#[serde(bound(deserialize = ""))]
pub struct UniqueKeyStateD<S, const Q: u32, const V: u32, const AT: u32> {
    pub qst: Read<Quorum, Q>,
    pub vts: New<Read<SmallMap<(), S>, V>>,
}
/// A pair value with a drop function of its own and the alignment of a word.
pub struct Owner<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for Owner<N> {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(self); }
}
/// Layout and drop of bytes::Bytes: the functions of the owner, then pointer, length and owner.
#[repr(C)]
pub struct ByteTable { clone: usize, to_vec: usize, to_mut: usize, is_unique: usize, release: unsafe fn(&mut *mut (), *const u8, usize) }
pub struct Bytes { table: &'static ByteTable, start: *const u8, len: usize, owner: *mut () }
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) { unsafe { (self.table.release)(&mut self.owner, self.start, self.len) } }
}
/// Size, first niche and drop glue of an EVM block header.
#[repr(C)]
pub struct Header { base_fee: Option<u64>, a: [u64; 6], extra: Bytes, b: [u64; 84] }
#[repr(C)]
pub struct SealedHeader { header: Header, hash: [u8; 32] }
/// Size of a transaction as a block holds it, which is larger than the one on the wire.
pub struct StoredTransaction([u128; 21]);
impl Drop for StoredTransaction {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(self); }
}
/// The lists of a block body: transactions, uncle headers and withdrawals.
pub struct SignedTransaction { signature: EvmSignature, transaction: Transaction }
pub struct Body<T> { transactions: Vec<T>, ommers: Vec<Header>, withdrawals: Option<Vec<[u64; 6]>> }
#[repr(C)]
pub struct Block { header: SealedHeader, rest: [u64; 2], body: Body<StoredTransaction> }
/// A transaction of one of five kinds, dropped by one function.
pub enum Transaction { A([u128; 13]), B([u128; 13]), C([u128; 13]), D([u128; 13]), E([u128; 13]) }
impl Drop for Transaction {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(self); }
}
pub struct EvmSignature { r: [u64; 4], s: [u64; 4], odd: bool }

pub mod at_4032e70 {
    use super::*;
    /// Fields of a settled outcome and of a settled question.
    pub struct Outcome { s: [(String, u64); 2], n: String, d: String, D: Option<Address>, f: f64, g: f64, e: String }
    pub struct Question { N: String, D: String, u: u64, o: Tree }
    #[derive(Deserialize)]
    pub struct SettledOutcomeHistory {
        pub sots: Read<IndexMap<u64, Outcome>, 0x3fcff30>,
        pub sotq: Read<IndexMap<u64, u64>, 0x3fc0d60>,
        pub sqts: Read<IndexMap<u64, Question>, 0x3fc2f60>,
        pub sqp: Read<VecDeque<u64>, 0x3fbc830>,
        pub sqpq: Read<VecDeque<u64>, 0x3fcf980>,
    }
}
/// One side of an outcome.
#[derive(Deserialize)]
pub struct Side { pub t: Read<u64, 0x46a6d80>, pub n: String }
pub mod at_40e67b0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct OutcomeSpec {
        pub s: New<[Side; 2]>,
        pub n: String,
        #[serde(default)] pub d: String,
        #[serde(default)] pub D: Read<Option<Address>, 0x451ae40>,
        #[serde(default)] pub f: f64,
    }
}
pub mod at_40c5220 {
    use super::*;
    fn apw() -> Duration { Duration(0.4) }
    #[derive(Deserialize)]
    pub struct LocusMisc {
        #[serde(default = "apw")] pub apw: Duration,
        #[serde(default)] pub ape: bool,
        #[serde(default)] pub tse: bool,
        #[serde(default)] pub mts: u64,
        #[serde(default)] pub nts: u64,
        #[serde(default)] pub uts: Read<OrEmpty<Address, u64>, 0x3c99c90>,
        #[serde(default)] pub scri: bool,
    }
}
pub mod at_40c92d0 {
    use super::*;
    use crate::earlier::at_4075fc0::BucketCounter;
    #[derive(Default)]
    pub struct LiquidationCounters { pub t: u64, pub s: u64, pub c: u64, pub u: u64, pub l: u64 }
    #[derive(Default)]
    pub struct AbstractionCounters {
        pub p: u64, pub m: u64, pub l: u64, pub L: u64, pub M: LiquidationCounters, pub b: LiquidationCounters, pub c: LiquidationCounters,
        pub s: BucketCounter, pub t: BucketCounter,
    }
    #[derive(Deserialize)]
    pub struct ExchangeCounters {
        #[serde(default)] pub tn: u64,
        #[serde(default)] pub vn: u64,
        #[serde(default)] pub tc: u64,
        #[serde(default)] pub sc: u64,
        #[serde(default)] pub to: u64,
        #[serde(default)] pub so: u64,
        #[serde(default)] pub ac: Read<AbstractionCounters, 0x4052350>,
        #[serde(default)] pub ad: u64,
    }
}
pub mod at_401bb80 {
    use super::*;
    #[derive(Deserialize)]
    pub struct SealedHeaderWire {
        pub hash: New<Read<[u8; 32], 0x3d411c0>>,
        pub header: Read<Header, 0x4056950>,
    }
}
pub mod at_4070c00 {
    use super::*;
    #[derive(Deserialize)]
    pub struct SealedBlockWire {
        pub header: Read<SealedHeader, 0x401bb80>,
        pub body: Read<Body<SignedTransaction>, 0x40e4060>,
    }
}
pub mod at_4065df0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct TransactionSignedWire {
        pub signature: Read<EvmSignature, 0x3d43190>,
        pub transaction: Read<Transaction, 0x44f0fe0>,
    }
}
pub mod at_40c7460 {
    use super::*;
    #[derive(Deserialize)]
    pub struct BuildBlockContext {
        pub mempool: Read<(SmallMap<Address, Vec<Dropped<0x160>>>, usize), 0x4038740>,
        pub bucket_guard: New<crate::earlier::at_40a1400::BucketGuard>,
        pub latest_block: Option<Read<Block, 0x4519ed0>>,
    }
}
pub mod at_40cbd40 {
    use super::*;
    #[derive(Deserialize)]
    pub struct L1ToEvmNativeTokenTransfer {
        pub wei: Read<[u64; 4], 0x43c5390>,
        pub user: Read<Address, 0x3d41ee0>,
    }
}
pub mod at_406a210 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct EvmEscrowLimits {
        pub n: u64,
        pub m: std::num::NonZeroU64,
    }
}
pub mod at_411bc80 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SettleOutcomeArgs {
        pub outcome: u64,
        pub settle_fraction: String,
        pub details: String,
        pub name_and_description: Read<(String, String), 0x4125050>,
        pub side_names: Read<[String; 2], 0x3fd3620>,
    }
}
pub mod at_4009ad0 {
    use super::*;
    pub enum Category { A, B, C, D }
    #[derive(Deserialize)]
    pub struct Proposal {
        pub title: String,
        pub description: String,
        pub end: Time,
        pub votes: Read<SmallMap<Address, [u64; 2]>, 0x3ca0640>,
        pub proposer: New<Hash<20>>,
        pub quorum: New<u64>,
        pub category: Read<Category, 0x3c31740>,
    }
}
#[derive(Deserialize)]
#[serde(bound(deserialize = ""))]
pub struct UserStateSerde<A, B, const S: u32, const L: u32, const AT: u32> {
    #[serde(rename = "b", alias = "book_order_keys", default)] pub book_order_keys: Read<BTreeSet<u64>, 0x3fc06a0>,
    #[serde(rename = "r", alias = "reduce_only_oids", default)] pub reduce_only_oids: Read<VecDeque<u64>, 0x3fbdea0>,
    #[serde(default)] pub U: Read<Option<SmallMap<u64, A>>, L>,
    #[serde(rename = "u", alias = "untriggered_orders", default)] pub untriggered_orders: Read<OrEmpty<u64, B>, S>,
}
pub type PriorityKey = (u64, u64);
#[derive(Deserialize)]
#[serde(bound(deserialize = ""))]
pub struct Level<const S: u32, const AT: u32> {
    #[serde(default)] pub f: Read<Option<u64>, 0x45155c0>,
    #[serde(default)] pub l: Read<Option<u64>, 0x45155c0>,
    #[serde(default)] pub p: Read<OrEmpty<PriorityKey, u64>, 0x3c77340>,
    #[serde(default)] pub q: Read<VecDeque<(DateTime, PriorityKey)>, 0x3fbdad0>,
    #[serde(default)] pub z: Read<Option<u64>, 0x45155c0>,
    pub s: Read<(u64, usize), S>,
}
crate::capture::readers! {
    HashHardQuorum<Hash<32>, 0x3c79590, 0x3c995c0, 0x4006190>;
    HashHardQuorum<Hash<32>, 0x3c79590, 0x3c995c0, 0x4037310>;
    HashHardQuorum<Hash<32>, 1, 1, 1>;
    HashHardQuorum<Hash<32>, 2, 2, 2>;
    HashHardQuorum<Hash<32>, 3, 3, 3>;
    HashHardQuorum<Hash<32>, 4, 4, 4>;
    UniqueKeyState<Voters<((), ()), Key, Signature>, 0x36792e0, 0x3cb1510, 0x4008df0>;
    UniqueKeyState<Voters<Address, Key, Signature>, 0x36792e0, 0x3caeab0, 0x402b240>;
    UniqueKeyState<Voters<Address, Key, ()>, 0x36792e0, 0x3c9c060, 0x40da1f0>;
    ValueState<(), Key, Signature, 0x3c9b2c0, 0x3c98000, 0x4035850>;
    ValueState<Address, Key, Signature, 0x3c9b2c0, 0x3c995c0, 0x40cc700>;
    ValueState<Address, Key, (), 0x3ca1ae0, 0x3c89e90, 0x4105ad0>;
    at_4029300::ValidatorL1StreamTracker;
    at_401ad80::PositionMap;
    at_40c8780::StakingLinkTracker;
    at_4038740::Mempool;
    at_401a090::UserData;
    at_3fda730::OpenOrderTracker;
    at_4032e70::SettledOutcomeHistory;
    at_40e67b0::OutcomeSpec;
    at_40c5220::LocusMisc;
    at_40c92d0::ExchangeCounters;
    at_401bb80::SealedHeaderWire;
    at_4070c00::SealedBlockWire;
    at_4065df0::TransactionSignedWire;
    at_40c7460::BuildBlockContext;
    at_40cbd40::L1ToEvmNativeTokenTransfer;
    at_406a210::EvmEscrowLimits;
    at_411bc80::SettleOutcomeArgs;
    at_4009ad0::Proposal;
    UserStateSerde<Owner<27>, Owner<25>, 0x3c8e470, 0x4517b70, 0x4018390>;
    UserStateSerde<(Owner<26>, u64), (Owner<24>, u64), 0x3c866e0, 0x451a480, 0x403fd60>;
    Level<0x40c29c0, 0x3fd6200>;
    Level<0x40132b0, 0x40c1080>;
}
