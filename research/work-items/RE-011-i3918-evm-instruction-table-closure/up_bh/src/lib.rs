#![forbid(unsafe_code)]
use revm_context::primitives::map::FbBuildHasher;
use revm_context::primitives::{Address, B256, HashMap, U256};
use revm_context::state::{AccountInfo, Bytecode};
use revm_database::DatabaseRef;
use std::convert::Infallible;

pub struct Store(pub u64);

#[inline(never)]
pub fn store_block_hash(s: &Store, n: u64) -> B256 {
    let mut b = B256::ZERO;
    b.0[0] = (s.0 ^ n) as u8;
    b.0[31] = (n & 0xff) as u8;
    std::hint::black_box(b)
}

impl DatabaseRef for Store {
    type Error = Infallible;
    fn basic_ref(&self, _: Address) -> Result<Option<AccountInfo>, Infallible> {
        Ok(None)
    }
    fn code_by_hash_ref(&self, _: B256) -> Result<Bytecode, Infallible> {
        Ok(Bytecode::default())
    }
    fn storage_ref(&self, _: Address, _: U256) -> Result<U256, Infallible> {
        Ok(U256::ZERO)
    }
    fn block_hash_ref(&self, n: u64) -> Result<B256, Infallible> {
        Ok(store_block_hash(self, n))
    }
}

#[inline(never)]
pub fn insert_bh(m: &mut HashMap<U256, B256, FbBuildHasher<32>>, k: U256, v: B256) {
    m.insert(k, v);
}
