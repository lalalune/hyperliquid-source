// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Sum of the genesis balances of a token (node #115, risk). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1_map;
use l1_map::L1Map;
use std::hint::black_box;

pub type Address = [u8; 20];
/// Genesis of a token, 0x58 bytes: balances by user, balances by existing token; the last 0x18 bytes are not read here.
#[repr(C)]
pub struct Genesis { pub users: L1Map<Address, u64>, pub tokens: L1Map<u64, u64>, pub rest: Vec<Address> }
#[repr(C)]
pub struct Spot { pub head: [u64; 158], pub geneses: L1Map<u64, Genesis> }

impl Spot {
    /// 0x3bf9d10: all genesis amounts of a token; zero without a genesis, `None` on overflow.
    #[inline(never)]
    pub fn genesis_total(&self, token: u64) -> Option<u64> {
        let Some(genesis) = self.geneses.get(&token) else { return Some(0) };
        let mut total = 0u64;
        for (_, wei) in genesis.users.iter() { total = total.checked_add(*wei)?; }
        for (_, wei) in genesis.tokens.iter() { total = total.checked_add(*wei)?; }
        Some(total)
    }
}
/// Build device: second user of the two iterators.
#[inline(never)]
pub fn rows<K: Copy, V: Copy>(map: &L1Map<K, V>) -> Vec<(K, V)> { map.iter().map(|(k, v)| (*k, *v)).collect() }

fn main() {
    L1Map::<u64, Genesis>::keep();
    black_box(Spot::genesis_total as fn(&Spot, u64) -> Option<u64>);
    black_box(rows::<Address, u64>(black_box(&L1Map::Large(Default::default()))));
    black_box(rows::<u64, u64>(black_box(&L1Map::Large(Default::default()))));
}
