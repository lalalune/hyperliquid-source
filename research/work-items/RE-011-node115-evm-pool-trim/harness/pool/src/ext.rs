//! Types and callees of the trim. The callees are matched in other packets; here they stay out of line and only their
//! signatures matter. They are private to this crate, so the calls are direct, as in the node.
use crate::l1_map::L1Map;
use crate::trim::{Pool, Tx};
use alloy_primitives::{Address, U256};
use std::mem::MaybeUninit;
use std::ptr::NonNull;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub struct Time {
    pub day: i32,
    pub secs: u32,
    pub nanos: u32,
}
/// A pool entry: the time it was added and the transaction.
#[repr(C)]
pub struct Pending(pub Time, pub Tx);
pub type Queues = L1Map<Address, Vec<Pending>>;

pub struct Account {
    pub balance: U256,
    pub code_hash: [u8; 32],
    pub nonce: u64,
}

/// Thin error object with its vtable first, like `anyhow::Error`.
pub struct VTable {
    drop: unsafe fn(NonNull<Head>),
}
pub struct Head {
    vtable: &'static VTable,
}
pub struct Boxed(NonNull<Head>);
impl Drop for Boxed {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { (self.0.as_ref().vtable.drop)(self.0) }
    }
}
pub enum DbError {
    Empty(u64),
    Missing(u64),
    Other(Boxed),
    Backend(String),
    Decode(Vec<u8>),
}

#[repr(C)]
pub struct Accounts(u64);
/// The account table starts at +32 of the state.
#[repr(C)]
pub struct Evm {
    head: [u64; 4],
    accounts: Accounts,
}
impl Evm {
    /// A failed read counts as a missing account.
    pub(crate) fn account(&self, user: &Address) -> Option<Account> {
        let key = *user;
        match read_account(&self.accounts, &key) {
            Ok(account) => account,
            Err(e) => {
                drop(e);
                None
            }
        }
    }
}

/// Stand-in for the 24-byte startup cell at 0x64f01c0. The trim forces it and does not read it.
pub(crate) static STARTUP: LazyLock<[u64; 3]> = LazyLock::new(|| [std::process::id() as u64; 3]);

extern "Rust" {
    fn opaque(x: *const u8, y: *const u8, out: *mut u8) -> usize;
}
macro_rules! ptr {
    ($x:expr) => {
        $x as *const _ as *const u8
    };
}
/// 0x3d48970
#[inline(never)]
pub(crate) fn read_account(accounts: &Accounts, user: &Address) -> Result<Option<Account>, DbError> {
    let mut out = MaybeUninit::uninit();
    unsafe {
        opaque(ptr!(accounts), ptr!(user), out.as_mut_ptr() as *mut u8);
        out.assume_init()
    }
}
/// 0x4212270
#[inline(never)]
pub(crate) fn insert(pool: &mut Pool, now: Time, user: Address, tx: Tx, prune: bool) -> bool {
    unsafe {
        opaque(ptr!(pool), ptr!(&now), std::ptr::null_mut());
        opaque(ptr!(&user), ptr!(&tx), prune as usize as *mut u8) & 1 == 1
    }
}
