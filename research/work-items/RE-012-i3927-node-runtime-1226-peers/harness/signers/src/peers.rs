//! Signers of recent checkpoints (#115 0x543d2b0 is the inner fold of `recent`).
use base::*;
use std::collections::{BTreeSet, VecDeque};

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[repr(C)]
pub struct Profile {
    prefix: [u64; 7],
    tag: u32,
    pub signer: Address,
    tail: u64,
}
#[repr(C)]
pub struct Context {
    prefix: [u64; 26],
    pub profiles: L1Map<Address, Profile>,
}
#[repr(C)]
pub struct Checkpoint {
    round: u64,
    rest: [u64; 9],
}
unsafe extern "Rust" {
    fn weights(checkpoint: &Checkpoint, chain: u8, ctx: &Context) -> L1Map<Address, u64>;
}

pub fn signers(owners: &BTreeSet<Address>, ctx: &Context) -> BTreeSet<Address> {
    owners
        .iter()
        .map(|o| {
            let o = *o;
            *ctx.profiles.get(&o).map_or(&o, |p| &p.signer)
        })
        .collect()
}
pub fn recent(set: &mut BTreeSet<Address>, rows: &VecDeque<Checkpoint>, chain: &u8, ctx: &Context) {
    set.extend(
        rows.iter()
            .rev()
            .take(2)
            .flat_map(|c| unsafe { weights(c, *chain, ctx) }.into_iter().map(|(a, _)| a)),
    );
}
pub fn first(c: &Checkpoint, chain: &u8, ctx: &Context) -> BTreeSet<Address> {
    unsafe { weights(c, *chain, ctx) }.into_iter().map(|(a, _)| a).collect()
}
pub fn add(set: &mut BTreeSet<Address>, a: Address) -> bool {
    set.insert(a)
}
pub static USERS: (
    fn(&BTreeSet<Address>, &Context) -> BTreeSet<Address>,
    fn(&mut BTreeSet<Address>, &VecDeque<Checkpoint>, &u8, &Context),
    fn(&Checkpoint, &u8, &Context) -> BTreeSet<Address>,
    fn(&mut BTreeSet<Address>, Address) -> bool,
) = (signers, recent, first, add);
