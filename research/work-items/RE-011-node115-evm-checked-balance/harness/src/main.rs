// MIT. Node #115 0x5ace330: read a contract balance and check it against the contract's storage.
// The node reaches this body through `[Address; N]::map`, so it is std's array-map wrapper around the
// closure below.
#![allow(improper_ctypes)]
mod keccak;
#[cfg(feature = "run")]
mod run;

use keccak::keccak256;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address([u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct B256([u8; 32]);
/// Little-endian limbs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256([u64; 4]);
impl U256 {
    #[inline]
    fn from_be(bytes: [u8; 32]) -> Self {
        // SAFETY: both types are 32 plain bytes.
        let l: [u64; 4] = unsafe { std::mem::transmute(bytes) };
        Self([l[3].swap_bytes(), l[2].swap_bytes(), l[1].swap_bytes(), l[0].swap_bytes()])
    }
}

/// One byte in the node. Values below 2 share a branch. The names are inferred.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
pub struct State([u64; 8]);

extern "Rust" {
    /// Slot 0x64e6cc8.
    fn read_storage(state: &State, who: Address, key: U256) -> U256;
}

/// Stand-in for 0x4345480, a 22 KB function that is not modelled. Only its signature matters here.
#[cfg(not(feature = "run"))]
#[inline(never)]
fn read_balance(state: &State, contract: &Address, owner: &Address) -> Option<U256> {
    let mut v = [0u64; 4];
    for i in 0..20 {
        v[i & 3] = v[i & 3].rotate_left(9) ^ state.0[i & 7] ^ (contract.0[i] as u64) << 8 ^ owner.0[i] as u64;
    }
    (v[3] & 7 != 3).then_some(U256(v))
}
#[cfg(feature = "run")]
use run::read_balance;

struct BalanceCall<'a> {
    contract: Address,
    owner: Address,
    state: &'a State,
}
impl BalanceCall<'_> {
    #[inline]
    fn run(&self) -> Option<U256> {
        read_balance(self.state, &self.contract, &self.owner)
    }
}

/// `keccak256(abi.encode(owner, 9))`: the entry of `owner` in a mapping at slot 9.
#[inline]
fn balance_slot(owner: &Address) -> B256 {
    let mut key = [0u8; 64];
    key[12..32].copy_from_slice(&owner.0);
    key[63] = 9;
    B256(keccak256(&key))
}

// `balance_slot` of the node's address constants at 0x929a78 and 0x929a8c.
const TESTNET_SLOT: B256 = B256([
    0xd4, 0x88, 0xf9, 0x26, 0x3f, 0xe4, 0xb2, 0x12, 0x77, 0xc9, 0x4c, 0xf7, 0x45, 0x4e, 0x21, 0x3f, //
    0x7f, 0xfa, 0x20, 0x47, 0x84, 0x47, 0x6d, 0x97, 0x95, 0xf7, 0x32, 0x04, 0x6e, 0xcb, 0x81, 0x21,
]);
const MAINNET_SLOT: B256 = B256([
    0x9f, 0xe5, 0x6f, 0xf8, 0xc0, 0xdb, 0x82, 0xc2, 0x6d, 0x0b, 0x6e, 0x63, 0x75, 0x7e, 0x11, 0xae, //
    0xfd, 0x9e, 0xc4, 0xcd, 0x0a, 0x65, 0x3d, 0xb8, 0x1a, 0x8a, 0x36, 0xa2, 0x16, 0xe3, 0xdf, 0xe3,
]);

macro_rules! balances {
    ($state:ident, $contract:ident, $account:ident, $chain:ident, $owners:ident) => {{
        let account = &$account;
        let chain = &$chain;
        $owners.map(|owner: Address| -> Option<U256> {
            let balance = BalanceCall { contract: $contract, owner, state: $state }.run()?;
            let ok = owner != *account || {
                let slot = match *chain {
                    Chain::Local | Chain::Sandbox => balance_slot(account),
                    Chain::Testnet => TESTNET_SLOT,
                    Chain::Mainnet => MAINNET_SLOT,
                };
                // SAFETY: plain values; the callee only reads `state`.
                unsafe { read_storage($state, $contract, U256::from_be(slot.0)) == balance }
            };
            ok.then_some(balance)
        })
    }};
}

// The node's callers are 0x5480650 (one owner) and 0x5480200 (two). These two are placeholders.
#[inline(never)]
fn one(state: &State, contract: Address, account: Address, chain: Chain, owners: [Address; 1]) -> Option<[U256; 1]> {
    let [a] = balances!(state, contract, account, chain, owners);
    Some([a?])
}
#[inline(never)]
fn two(state: &State, contract: Address, account: Address, chain: Chain, owners: [Address; 2]) -> Option<[U256; 2]> {
    let [a, b] = balances!(state, contract, account, chain, owners);
    Some([a?, b?])
}

fn main() {
    black_box(one as *const ());
    black_box(two as *const ());
    #[cfg(feature = "run")]
    run::check();
}
