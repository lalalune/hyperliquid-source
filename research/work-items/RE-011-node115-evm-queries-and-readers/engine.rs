// Layout probes for the account and storage reads. Payload names are inferred.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type Addr = [u8; 20];
#[derive(Clone, Copy, Default)]
pub struct Word(pub [u64; 4]);

#[repr(C)]
pub struct State(pub [u64; 4], pub [u64; 578], pub [u64; 2]);

pub struct SlotKey {
    pub address: Addr,
    pub slot: Word,
}

#[repr(C)]
pub struct Account {
    pub balance: Word,
    pub hash: [u8; 32],
    pub nonce: u64,
}

pub enum DbError {
    Empty(u64),
    Missing(u64),
    Other(anyhow::Error),
    Backend(String),
    Decode(Vec<u8>),
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(State, 1) == 32 && offset_of!(State, 2) == 0x1230);
    assert!(offset_of!(SlotKey, address) == 32 && size_of::<SlotKey>() == 56);
    assert!(size_of::<Result<Option<Account>, DbError>>() == 80);
    assert!(size_of::<Result<Option<Word>, DbError>>() == 40);
};

unsafe extern "Rust" {
    fn read_account(s: &[u64; 578], who: &Addr) -> Result<Option<Account>, DbError>;
    fn read_slot(s: &[u64; 2], key: &SlotKey) -> Result<Option<Word>, DbError>;
}

#[inline(never)]
fn raw_account(s: &[u64; 578], who: &Addr) -> Result<Option<Account>, DbError> {
    unsafe { read_account(s, who) }
}

#[inline(never)]
fn raw_slot(s: &[u64; 2], key: &SlotKey) -> Result<Option<Word>, DbError> {
    unsafe { read_slot(s, key) }
}

pub fn account(s: &[u64; 578], who: &Addr) -> Option<Account> {
    let a = *who;
    match raw_account(s, &a) {
        Ok(v) => v,
        Err(e) => {
            drop(e);
            None
        }
    }
}
pub fn slot(s: &[u64; 2], who: &Addr, key: &Word) -> Option<Word> {
    let address = *who;
    let slot = *key;
    let k = SlotKey { address, slot };
    match raw_slot(s, &k) {
        Ok(v) => v,
        Err(e) => {
            drop(e);
            None
        }
    }
}
