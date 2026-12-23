//! Clean-room harness for node #115 0x43c8b20 (EvmDb::block_hash_ref): look the block number up in the
//! L1Map<U256, B256> at EvmDb+0x1b20 (VecDeque binary search or BTreeMap search); on a miss return
//! keccak256 of the decimal string of the number. user_* and other_* are company functions that give the
//! L1Map/VecDeque/BTreeMap instantiations extra callers; they are build devices, not claims about the node.
use alloy_primitives::{keccak256, B256, U256};
use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    pub fn get(&self, k: &K) -> Option<&V> {
        match self {
            L1Map::Small(d) => d.binary_search_by(|(x, _)| x.cmp(k)).ok().and_then(|i| d.get(i)).map(|(_, v)| v),
            L1Map::Large(m) => m.get(k),
        }
    }
}

#[repr(C)]
pub struct EvmDb {
    pub _pad: [u8; 0x1b20],
    pub block_hashes: L1Map<U256, B256>,
}

#[no_mangle]
#[inline(never)]
pub fn evm_block_hash_43c8b20(db: &EvmDb, number: u64) -> Result<B256, Infallible> {
    if let Some(h) = db.block_hashes.get(&U256::from(number)) {
        return Ok(*h);
    }
    let s = number.to_string();
    let hash = keccak256(&s);
    Ok(hash)
}

#[inline(never)]
pub fn other_small(d: &VecDeque<(U256, B256)>, k: &U256) -> Result<usize, usize> {
    d.binary_search_by(|(x, _)| x.cmp(k))
}

#[inline(never)]
pub fn other_large(m: &BTreeMap<U256, B256>, k: &U256) -> Option<B256> {
    m.get(k).copied()
}


#[inline(never)]
pub fn user_0(m: &L1Map<U256, B256>, k: u64) -> Option<B256> {
    m.get(&U256::from(k.wrapping_mul(3))).copied()
}

#[inline(never)]
pub fn user_1(m: &L1Map<U256, B256>, k: u64) -> Option<B256> {
    m.get(&U256::from(k.wrapping_mul(4))).copied()
}

#[inline(never)]
pub fn user_2(m: &L1Map<U256, B256>, k: u64) -> Option<B256> {
    m.get(&U256::from(k.wrapping_mul(5))).copied()
}

#[inline(never)]
pub fn user_3(m: &L1Map<U256, B256>, k: u64) -> Option<B256> {
    m.get(&U256::from(k.wrapping_mul(6))).copied()
}

#[inline(never)]
pub fn user_4(m: &L1Map<U256, B256>, k: u64) -> Option<B256> {
    m.get(&U256::from(k.wrapping_mul(7))).copied()
}

#[inline(never)]
pub fn user_5(m: &L1Map<U256, B256>, k: u64) -> Option<B256> {
    m.get(&U256::from(k.wrapping_mul(8))).copied()
}

fn main() {
    let db: &EvmDb = black_box(Box::leak(Box::new(EvmDb { _pad: [0; 0x1b20], block_hashes: L1Map::Small(VecDeque::new()) })));
    black_box(evm_block_hash_43c8b20(db, black_box(7)));
    black_box(other_small(black_box(&VecDeque::new()), &U256::ZERO));
    black_box(other_large(black_box(&BTreeMap::new()), &U256::ZERO));
    black_box(keccak256(black_box(b"x")));
    black_box(user_0(black_box(&db.block_hashes), black_box(0)));
    black_box(user_1(black_box(&db.block_hashes), black_box(1)));
    black_box(user_2(black_box(&db.block_hashes), black_box(2)));
    black_box(user_3(black_box(&db.block_hashes), black_box(3)));
    black_box(user_4(black_box(&db.block_hashes), black_box(4)));
    black_box(user_5(black_box(&db.block_hashes), black_box(5)));

}
