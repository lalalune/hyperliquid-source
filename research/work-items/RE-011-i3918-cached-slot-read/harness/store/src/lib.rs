//! Layout stand-in for the node's account store behind revm's cache.
use revm_database::{
    primitives::{Address, B256, U256},
    state::{AccountInfo, Bytecode},
    DatabaseRef,
};
use std::{convert::Infallible, ptr::NonNull};
/// Table errors own a string, a byte vector or a thin boxed error.
pub enum Fault {
    Code(u64),
    Line(u64),
    Boxed(Thin),
    Text(String),
    Bytes(Vec<u8>),
}
pub struct Thin(NonNull<unsafe fn(NonNull<u8>)>);
impl Drop for Thin {
    fn drop(&mut self) {
        unsafe { (*self.0.as_ptr())(self.0.cast()) }
    }
}
pub struct Accounts(u8);
#[repr(C)]
pub struct Store {
    head: [u64; 4],
    accounts: Accounts,
}
pub struct Row {
    balance: U256,
    code_hash: B256,
    nonce: u64,
}
extern "Rust" {
    fn row(db: &Accounts, key: &Address) -> Result<Option<Row>, Fault>;
    fn slot(db: &Store, key: &Address, slot: &U256) -> Result<U256, Fault>;
    fn hash(db: &Store, n: u64) -> B256;
    fn code(db: &Store, key: &B256) -> Result<Bytecode, Fault>;
}
impl DatabaseRef for Store {
    type Error = Infallible;
    #[inline(never)]
    fn basic_ref(&self, key: Address) -> Result<Option<AccountInfo>, Infallible> {
        let found = match unsafe { row(&self.accounts, &{ key }) } {
            Ok(v) => v,
            Err(e) => {
                drop(e);
                None
            }
        };
        Ok(found.map(|r| AccountInfo { balance: r.balance, nonce: r.nonce, code_hash: r.code_hash, account_id: None, code: None }))
    }
    #[inline(never)]
    fn storage_ref(&self, a: Address, k: U256) -> Result<U256, Infallible> {
        Ok(unsafe { slot(self, &{ a }, &{ k }) }.unwrap_or_default())
    }
    fn block_hash_ref(&self, n: u64) -> Result<B256, Infallible> {
        Ok(unsafe { hash(self, n) })
    }
    fn code_by_hash_ref(&self, h: B256) -> Result<Bytecode, Infallible> {
        Ok(unsafe { code(self, &h) }.unwrap_or_default())
    }
}
