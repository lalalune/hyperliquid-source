//! Structs whose JSON reader is at the #115 address in the module name.
use crate::stand_ins::*;
use indexmap::IndexMap;
use serde::Deserialize;
use small_map::SmallMap;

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
}
