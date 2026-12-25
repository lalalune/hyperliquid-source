//! What the function needs of the exchange state, in two layouts.
use crate::err::L1Err;
use crate::evm::Evm;
use crate::l1_map::L1Map;
use indexmap::IndexMap;
use std::hint::black_box;

pub type Address = [u8; 20];

/// The record that the caller passes by reference: a token index and four addresses.
#[repr(C)]
pub struct Request { pub token_index: u64, pub a: Address, pub b: Address, pub c: Address, pub d: Address }
/// Token row (0x158 bytes); +0x12c holds the token's optional EVM contract.
#[repr(C)]
pub struct Token { _p: [u64; 37], _q: [u8; 4], pub contract: Option<Address>, _r: [u8; 3], _s: [u64; 2] }
const _: [(); 0x158] = [(); std::mem::size_of::<Token>()];
const _: [(); 0x12c] = [(); std::mem::offset_of!(Token, contract)];
/// The stored link (0xa0 bytes). rustc puts the two maps first.
pub struct Link {
    pub a: Address,
    pub b: Address,
    pub c: Address,
    pub d: Address,
    pub done: bool,
    pub first: L1Map<u64, [u64; 2]>,
    pub count: u64,
    pub second: L1Map<u64, [u64; 2]>,
}
const _: [(); 0xa0] = [(); std::mem::size_of::<Link>()];
/// Addresses that are already registered; the bucket has its key at +0x48.
pub type Registry = IndexMap<Address, [u64; 8]>;

macro_rules! state {
    ($name:ident, $registry:expr, $evm:expr) => {
        #[repr(C)]
        pub struct $name {
            _p0: [u8; 0xa8],
            pub tokens: Vec<Token>,
            _p1: [u8; 0x398 - 0xc0],
            pub links: L1Map<u64, Link>,
            _p2: [u8; $registry - 0x3b8],
            pub registry: Registry,
            _p3: [u8; $evm - $registry - std::mem::size_of::<Registry>()],
            pub evm: Evm,
        }
    };
}
state!(ShortState, 0x968, 0x1108);
state!(LongState, 0x14d8, 0x1c78);

macro_rules! check {
    ($name:ident, $state:ty) => {
        /// Boundary of the address check (0x55cdd30 and 0x2c57e90 for the short state, 0x55cd8a0 for the long one).
        #[inline(never)]
        pub(crate) fn $name(state: &$state, mut address: Address, second: bool) -> Result<(), L1Err> {
            black_box((&mut address, second, state));
            if black_box(address[0]) == 3 { return Err(L1Err::Msg1(String::from("c"))); }
            Ok(())
        }
    };
}
check!(check_short, ShortState);
check!(check_long, LongState);

/// Further users of the registry's lookup; they keep it out of line (a build device).
#[inline(never)]
pub(crate) fn registry_users(registry: &mut Registry, address: Address, row: [u64; 8]) -> bool {
    registry.insert(address, row);
    registry.contains_key(&address) && registry.get(&address).is_some()
}
