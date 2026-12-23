//! Reconstruction of the EVM state commit into the LtHash tables (#115 0x38c3240).
//! Built for its objects only; never run.
use revm_context::primitives::{Address, B256, KECCAK_EMPTY, U256};
use revm_context::state::{Account, AccountInfo, EvmState};
use std::sync::LazyLock;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod build_mode {
    use std::sync::LazyLock;
    #[inline(never)]
    fn init() -> String {
        std::hint::black_box(String::new())
    }
    pub static BUILD_MODE: LazyLock<String> = LazyLock::new(init);
}

pub mod lt {
    use super::*;
    #[repr(C)]
    pub struct Lt {
        pub w: [u64; 8],
    }
    impl Lt {
        #[inline(never)]
        pub fn remove_batch(&mut self, prefix: &[u8]) -> usize {
            std::hint::black_box((self as *mut Self, prefix)); 0
        }
        #[inline(never)]
        pub fn remove_slot(&mut self, k: &(U256, Address)) -> bool {
            std::hint::black_box((self as *mut Self, k)); false
        }
        #[inline(never)]
        pub fn update(&mut self, k: &(U256, Address), v: &U256) {
            std::hint::black_box((self as *mut Self, k, v));
        }
    }
}

#[derive(PartialEq, Eq)]
pub struct Record {
    pub balance: U256,
    pub code_hash: B256,
    pub nonce: u64,
}

impl Record {
    const EMPTY: Self = Self { balance: U256::ZERO, code_hash: KECCAK_EMPTY, nonce: 0 };
    fn is_empty(&self) -> bool {
        *self == Self::EMPTY
    }
}

#[repr(C)]
pub struct Db {
    pub head: [u64; 0x242],
    pub lt: lt::Lt,
}

impl Db {
    #[inline(never)]
    pub fn remove_account(&mut self, a: &Address) -> bool {
        std::hint::black_box((self as *mut Self, a)); false
    }
    #[inline(never)]
    pub fn put_account(&mut self, a: &Address, info: AccountInfo) -> Record {
        let AccountInfo { balance, nonce, code_hash, code, .. } = info;
        std::hint::black_box((self as *mut Self, a));
        drop(std::hint::black_box(code));
        Record { balance, code_hash, nonce }
    }

    #[inline(never)]
    pub fn commit(&mut self, state: EvmState) {
        for (ref address, account) in state {
            if !account.is_touched() {
                continue;
            }
            if account.is_selfdestructed() {
                LazyLock::force(&build_mode::BUILD_MODE);
                self.remove_account(address);
                let prefix = *address;
                self.lt.remove_batch(prefix.as_slice());
                continue;
            }
            let Record { balance, code_hash, nonce } = self.put_account(address, account.info);
            if !(balance.is_zero() && nonce == 0 && code_hash == KECCAK_EMPTY) {
                for (key, slot) in account.storage {
                    if !slot.is_changed() {
                        continue;
                    }
                    let k = (key, *address);
                    let value = slot.present_value;
                    if value.is_zero() {
                        self.lt.remove_slot(&k);
                    } else {
                        self.lt.update(&k, &value);
                    }
                }
            }
        }
    }
}

fn main() {
    let db: &mut Db = unsafe { &mut *std::hint::black_box(std::ptr::null_mut()) };
    db.commit(std::hint::black_box(EvmState::default()));
}
