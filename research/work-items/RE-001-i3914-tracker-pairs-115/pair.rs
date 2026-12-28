use node115_alt_trading_action_serialize::types::{Hash, L1Map, Signature, H160};
use serde::{ser::SerializeTuple, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
pub struct Proposal(pub Hash);
#[derive(Serialize)]
pub struct ValueState {
    pub vks: L1Map<Hash, Signature>,
    pub hvs: L1Map<H160, Signature>,
}
#[derive(Serialize)]
pub enum QuorumStatus {
    Q(Proposal),
    N,
}
#[derive(Serialize)]
pub struct UniqueKeyState {
    pub qst: QuorumStatus,
    pub vts: L1Map<Proposal, ValueState>,
}
type Owned = rmp_serde::Serializer<Vec<u8>>;
type Pair = (Proposal, ValueState);
fn main() {
    black_box(Vec::<u8>::reserve as *const ());
    black_box(<[Pair]>::serialize::<&mut Owned> as *const ());
    black_box(Vec::<Pair>::serialize::<&mut Owned> as *const ());
    black_box(<<&mut Owned as Serializer>::SerializeTuple as SerializeTuple>::end as *const ());
    black_box(<(ValueState, u64)>::serialize::<&mut Owned> as *const ());
    black_box(<(u64, ValueState)>::serialize::<&mut Owned> as *const ());
    black_box(<(String, ValueState)>::serialize::<&mut Owned> as *const ());
    black_box(<std::collections::VecDeque<Pair>>::serialize::<&mut Owned> as *const ());
    black_box(<std::collections::BTreeSet<Pair>>::serialize::<&mut Owned> as *const ());
    black_box(rmp::encode::write_array_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_uint::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_str::<Vec<u8>> as *const ());
    black_box(UniqueKeyState::serialize::<&mut Owned> as *const ());
    black_box(<L1Map<H160, ValueState>>::serialize::<&mut Owned> as *const ());
}
