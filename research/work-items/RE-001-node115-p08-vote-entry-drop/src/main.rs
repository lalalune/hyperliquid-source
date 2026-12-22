//! Probe for node 115 FDE 0x5b25ff0 (MIT). It is compiled by build.sh and never run.
//! `ValidatorL1VoteAction` and `OutcomeDeployOperation` come from the repository crate
//! src/node115-alt-trading-action-deserialize. `Entry` is a stand-in named for this packet: the node drop shows
//! only the action at +0x20 and an `Option<BTreeSet<[u8; 20]>>` at +0 (0xe8-byte leaves, 0x148-byte internal nodes), dropped in that order. Its plain fields
//! (`expire_time`, `quorum_reached`) follow `ValidatorL1VoteEntry` in src/info-api and are not visible in the drop.
use alt::outcome::OutcomeDeployOperation;
use alt::vote_global::ValidatorL1VoteAction;
use std::collections::BTreeSet;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Entry {
    pub expire_time: u64,
    pub action: ValidatorL1VoteAction,
    pub votes: Option<BTreeSet<[u8; 20]>>,
    pub quorum_reached: bool,
}

// Build devices, not claims about node callers: the address-taken drops keep the
// OutcomeDeployOperation drop out of line, and a second never-inlined consumer of the
// set makes rustc inline BTreeMap::drop into the entry drop, as in the node.
#[used]
#[no_mangle]
static K1: unsafe fn(*mut Entry) = std::ptr::drop_in_place::<Entry>;
#[used]
#[no_mangle]
static K2: unsafe fn(*mut OutcomeDeployOperation) = std::ptr::drop_in_place::<OutcomeDeployOperation>;
#[no_mangle]
pub fn u1(x: OutcomeDeployOperation) {
    drop(x)
}
#[no_mangle]
pub fn u2(x: Option<OutcomeDeployOperation>, y: Option<OutcomeDeployOperation>) {
    drop(y);
    drop(x)
}
#[no_mangle]
#[inline(never)]
pub fn c1(m: BTreeSet<[u8; 20]>) -> Vec<[u8; 20]> {
    m.into_iter().collect()
}

fn main() {}
