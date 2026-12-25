//! Boundary of the EVM state database. The names are inferred; the layouts follow the readers 0x434cff0, 0x434d160 and
//! 0x434d930 of node #115. The lookup itself (0x3d48970) stays opaque.
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { malloc(l.size()) } }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { sdallocx(p, l.size(), 0) } }
    }
    #[global_allocator]
    static ALLOCATOR: Jemalloc = Jemalloc;
}

pub type Address = [u8; 20];
#[derive(Clone, Copy, Default)]
pub struct Word(pub [u64; 4]);

/// The account table starts at +32 of the state.
#[repr(C)]
pub struct State(pub [u64; 4], pub [u64; 578], pub [u64; 2]);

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

unsafe extern "Rust" {
    fn read_account(s: &[u64; 578], who: &Address) -> Result<Option<Account>, DbError>;
}

#[inline(never)]
fn raw_account(s: &[u64; 578], who: &Address) -> Result<Option<Account>, DbError> {
    unsafe { read_account(s, who) }
}

/// A failed read counts as a missing account.
pub fn account(s: &[u64; 578], who: &Address) -> Option<Account> {
    let key = *who;
    match raw_account(s, &key) {
        Ok(v) => v,
        Err(e) => {
            drop(e);
            None
        }
    }
}
