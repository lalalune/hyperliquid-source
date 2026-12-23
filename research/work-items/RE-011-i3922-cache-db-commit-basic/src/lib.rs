//! MIT. Compile-only probe: the published CacheDB over a borrowed account store.
use evmdb::Store;
use revm_database::{
    primitives::{Address, U256},
    CacheDB, Database,
};

type Cache<'a> = CacheDB<&'a Store>;

#[inline(never)]
pub fn balance(db: &mut Cache, a: Address) -> U256 {
    db.basic(a).ok().flatten().map(|x| x.balance).unwrap_or_default()
}
#[inline(never)]
pub fn nonce(db: &mut Cache, a: Address) -> u64 {
    db.basic(a).ok().flatten().map(|x| x.nonce).unwrap_or_default()
}

#[cfg(feature = "commit")]
pub mod changes {
    use super::*;
    use revm_database::{primitives::AddressMap, state::Account, DatabaseCommit};

    #[inline(never)]
    pub fn apply(db: &mut Cache, m: AddressMap<Account>) -> u64 {
        db.commit(m);
        1
    }
    #[inline(never)]
    pub fn apply_two(db: &mut Cache, m: AddressMap<Account>, n: AddressMap<Account>) {
        db.commit(m);
        db.commit(n)
    }
    #[inline(never)]
    pub fn put_slot(db: &mut Cache, a: Address, k: U256, v: U256) {
        let _ = db.insert_account_storage(a, k, v);
    }
}
pub mod company;
