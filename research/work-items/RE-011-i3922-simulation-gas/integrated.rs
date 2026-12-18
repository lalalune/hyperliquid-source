// MIT. Compile-only REVM witness. Only basic_ref is reached.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use revm_database::{
    primitives::{Address, B256, U256},
    state::{AccountInfo, Bytecode},
    CacheDB, Database, DatabaseRef,
};
use std::convert::Infallible;
type Reply = Result<Option<AccountInfo>, Infallible>;
pub struct State(u64);
extern "Rust" {
    fn basic_ref(db: &State, key: Address) -> Reply;
}
impl DatabaseRef for State {
    type Error = Infallible;
    #[inline(always)]
    fn basic_ref(&self, key: Address) -> Reply {
        unsafe { basic_ref(self, key) }
    }
    fn storage_ref(&self, _: Address, _: U256) -> Result<U256, Infallible> {
        unreachable!()
    }
    fn block_hash_ref(&self, _: u64) -> Result<B256, Infallible> {
        unreachable!()
    }
    fn code_by_hash_ref(&self, _: B256) -> Result<Bytecode, Infallible> {
        unreachable!()
    }
}
type Context<'a> = CacheDB<&'a State>;
#[repr(C)]
pub struct Tx {
    prefix: [u64; 10],
    price: u128,
    value: U256,
    rest: [u8; 104],
    #[cfg(shift)]
    offset: u8,
    address: Address,
}
#[inline(never)]
fn gas(cache: &mut Context, tx: &Tx) -> Result<u64, (U256, U256)> {
    let initial = cache
        .basic(tx.address)
        .ok()
        .flatten()
        .map(|account| account.balance)
        .unwrap_or_default();
    #[cfg(not(reverse))]
    let error = (tx.value, initial);
    #[cfg(reverse)]
    let error = (initial, tx.value);
    let spare = initial.checked_sub(tx.value).ok_or(error)?;
    let quotient = spare.checked_div(U256::from(tx.price)).unwrap_or_default();
    Ok(quotient.saturating_to())
}

#[inline(never)]
pub fn keep(cache: &mut Context, tx: &Tx) {
    let _ = std::hint::black_box(gas(cache, tx));
}
