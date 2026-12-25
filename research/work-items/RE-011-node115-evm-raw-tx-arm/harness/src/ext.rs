//! Callees and types of the action. The callees are matched elsewhere; here they are undefined symbols or kept out of
//! line, and only their signatures matter.
use crate::arm::Tx;
use crate::error::{EthApiError, Status};
use alloy_primitives::{Address, B256, U256};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Default)]
pub struct Time {
    pub day: i32,
    pub secs: u32,
    pub nanos: u32,
}
#[derive(Default)]
#[repr(C)]
pub struct User {
    pub first: u64,
    pub count: u64,
    pub time: Time2,
    pub big_blocks: bool,
}
pub type Time2 = Time;
#[repr(C)]
pub struct UserMap([u64; 4]);
pub struct Staking(#[allow(dead_code)] u64);
#[repr(C)]
pub struct Pool([u64; 118]);
#[repr(C, align(8))]
pub struct Evm {
    head: [u8; 0x2240],
    pub small: Pool,
    pub big: Pool,
}
#[repr(transparent)]
pub struct Part(#[allow(dead_code)] u8);
pub struct PoolUpdate<'a> {
    pub network: u8,
    pub state: &'a Part,
    pub a: &'a Part,
    pub b: &'a Part,
    pub c: &'a Part,
    pub d: &'a Part,
    pub e: &'a Part,
    pub f: &'a Part,
    pub g: &'a Part,
    pub h: &'a Part,
    pub i: &'a Part,
    pub j: &'a Part,
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Key(pub [u8; 20]);
pub struct ChainConfig {
    pub deployers: BTreeSet<Key>,
}
#[repr(C)]
pub struct ChainSpec {
    head: [u8; 0x378],
    pub chain_id: u64,
}
pub struct AccountInfo {
    pub nonce: u64,
    pub balance: U256,
    pub code: Option<B256>,
}
pub struct Gas {
    pub initial: u64,
    pub state: u64,
    pub refund: u64,
    pub floor: u64,
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum SpecId {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
}
pub struct Entry<'a>(#[allow(dead_code)] [u64; 8], #[allow(dead_code)] &'a mut UserMap);

mod sym {
    use super::*;
    extern "Rust" {
        pub fn chain_config(network: u8) -> &'static ChainConfig;
        pub fn chain_spec(network: u8) -> &'static std::sync::Arc<ChainSpec>;
        pub fn is_active_validator(staking: &Staking, user: &Address) -> bool;
        pub fn calculate_initial_tx_gas(
            spec: SpecId,
            input: &[u8],
            create: bool,
            accounts: u64,
            slots: u64,
            auths: u64,
        ) -> Gas;
        pub fn account_info(evm: &Evm, user: &Address) -> AccountInfo;
        pub fn opaque(x: *const u8, y: *const u8, out: *mut u8) -> usize;
        pub fn submit(evm: &Evm, big: bool, tx: Tx, update: &PoolUpdate<'_>) -> Result<(), Status>;
    }
}
#[inline(always)]
pub fn chain_config(n: u8) -> &'static ChainConfig {
    unsafe { sym::chain_config(n) }
}
#[inline(always)]
pub fn chain_spec(n: u8) -> &'static std::sync::Arc<ChainSpec> {
    unsafe { sym::chain_spec(n) }
}
#[inline(always)]
pub fn is_active_validator(s: &Staking, u: &Address) -> bool {
    unsafe { sym::is_active_validator(s, u) }
}
#[inline(always)]
pub fn calculate_initial_tx_gas(s: SpecId, i: &[u8], c: bool, a: u64, b: u64, d: u64) -> Gas {
    unsafe { sym::calculate_initial_tx_gas(s, i, c, a, b, d) }
}
#[inline(always)]
pub fn account_info(e: &Evm, u: &Address) -> AccountInfo {
    unsafe { sym::account_info(e, u) }
}
#[inline(always)]
pub fn submit(e: &Evm, b: bool, t: Tx, u: &PoolUpdate<'_>) -> Result<(), Status> {
    unsafe { sym::submit(e, b, t, u) }
}

/// Callees defined elsewhere in the binary. Only their signatures matter here; the bodies are opaque.
pub mod local {
    use super::*;
    macro_rules! p {
        ($x:expr) => {
            $x as *const _ as *const u8
        };
    }
    #[inline(never)]
    pub fn user_get<'a>(m: &'a UserMap, u: &Address) -> Option<&'a User> {
        unsafe { (sym::opaque(p!(m), p!(u), std::ptr::null_mut()) as *const User).as_ref() }
    }
    #[inline(never)]
    pub fn user_entry<'a>(m: &'a mut UserMap, u: Address) -> Entry<'a> {
        let mut e = [0u64; 8];
        unsafe { sym::opaque(p!(m), p!(&u), e.as_mut_ptr().cast()) };
        Entry(e, m)
    }
    #[inline(never)]
    pub fn or_default<'a>(e: Entry<'_>) -> &'a mut User {
        unsafe { &mut *(sym::opaque(p!(&e), std::ptr::null(), std::ptr::null_mut()) as *mut User) }
    }
    #[inline(never)]
    pub fn residual(s: &Part, u: Address) -> bool {
        unsafe { sym::opaque(p!(s), p!(&u), std::ptr::null_mut()) & 1 == 1 }
    }
    #[inline(never)]
    pub fn mul(a: U256, b: U256) -> U256 {
        let mut r = std::mem::MaybeUninit::uninit();
        unsafe {
            sym::opaque(p!(&a), p!(&b), r.as_mut_ptr() as *mut u8);
            r.assume_init()
        }
    }
    #[inline(never)]
    pub fn check_pending(q: &Pool, t: Time, u: Address, tx: &Tx) -> Result<(), EthApiError> {
        let mut e = std::mem::MaybeUninit::uninit();
        unsafe {
            sym::opaque(p!(q), p!(&t), e.as_mut_ptr() as *mut u8);
            sym::opaque(p!(&u), p!(tx), e.as_mut_ptr() as *mut u8);
            e.assume_init()
        }
    }
    #[inline(never)]
    pub fn recover_raw_transaction(data: &[u8]) -> Result<Tx, EthApiError> {
        let mut e = std::mem::MaybeUninit::uninit();
        unsafe {
            sym::opaque(data.as_ptr(), data.len() as *const u8, e.as_mut_ptr() as *mut u8);
            e.assume_init()
        }
    }
}
pub use local::*;

macro_rules! state {
    ($name:ident $shift:literal) => {
        #[repr(C, align(16))]
        pub struct $name {
            bytes: [u8; 0x4270 + $shift + 0x40],
        }
        impl $name {
            #[inline(always)]
            fn at<T>(&self, o: usize) -> &T {
                unsafe { &*(self.bytes.as_ptr().add(o) as *const T) }
            }
        }
        impl crate::arm::State for $name {
            #[inline(always)]
            fn enabled(&self) -> bool {
                *self.at(0x42ad + $shift)
            }
            #[inline(always)]
            fn network(&self) -> u8 {
                *self.at(0xb9a + $shift)
            }
            #[inline(always)]
            fn time(&self) -> &Time {
                self.at(0x60)
            }
            #[inline(always)]
            fn staking(&self) -> &Staking {
                self.at(0x3f08 + $shift)
            }
            #[inline(always)]
            fn evm(&self) -> &Evm {
                self.at(0x1108 + $shift)
            }
            #[inline(always)]
            fn users(&self) -> &UserMap {
                self.at(0x3ff8 + $shift)
            }
            #[inline(always)]
            fn users_mut(&mut self) -> &mut UserMap {
                unsafe { &mut *(self.bytes.as_mut_ptr().add(0x3ff8 + $shift) as *mut UserMap) }
            }
            #[inline(always)]
            fn is_residual(&self, user: Address) -> bool {
                residual(self.at(0), user)
            }
            #[inline(always)]
            fn update(&self) -> PoolUpdate<'_> {
                PoolUpdate {
                    network: self.network(),
                    state: self.at(0),
                    a: self.at(0x3ac0 + $shift),
                    b: self.at(0x7c0 + $shift),
                    c: self.at(0x80),
                    d: self.at(0x3ad8 + $shift),
                    e: self.at(0xa18 + $shift),
                    f: self.at(0xd88 + $shift),
                    g: self.at(0x968 + $shift),
                    h: self.at(0x4018 + $shift),
                    i: self.at(0x4250 + $shift),
                    j: self.at(0x670),
                }
            }
        }
    };
}
state!(Central 0);
state!(Recording 0xb70);
