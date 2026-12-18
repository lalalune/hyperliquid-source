use alt_state_decode::{Hash32, Proposal};
use small_map::SmallMap;
use std::hint::black_box;

#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct L1TxHash(Hash32);

type Proposals = SmallMap<L1TxHash, Proposal>;
const _: () = assert!(size_of::<(L1TxHash, Proposal)>() == 160);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Proposals>(data)));
    drop(black_box(serde_json::from_slice::<Proposals>(data)));
}
