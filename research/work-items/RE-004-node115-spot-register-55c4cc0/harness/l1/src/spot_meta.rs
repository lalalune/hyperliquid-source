// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node 115 0x55c86c0..0x55c8c5f (1439 B): set or unset the USDC EVM contract.
use crate::{Address, Totals};
use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::LazyLock;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct Balance { pub total: u64, pub hold: u64, pub entry_ntl: u64 }

#[repr(C)]
pub struct UserSpot { pub balances: L1Map<u64, Balance>, pub rest: [u64; 6] }

impl Default for UserSpot {
    #[inline(never)]
    fn default() -> Self { black_box(Self { balances: L1Map::Large(BTreeMap::new()), rest: [0; 6] }) }
}

static EMPTY_USER: LazyLock<UserSpot> = LazyLock::new(UserSpot::default);

#[inline(never)]
fn ring_search(ring: &VecDeque<(u64, Balance)>, k: &u64) -> Result<usize, usize> {
    ring.binary_search_by(|(key, _)| key.cmp(k))
}

impl UserSpot {
    #[inline]
    fn balance(&self, token: u64) -> Balance {
        match &self.balances {
            L1Map::Small(ring) => ring_search(ring, &token).ok().and_then(|i| ring.get(i)).map(|(_, v)| *v),
            L1Map::Large(tree) => tree.get(&token).copied(),
        }
        .unwrap_or_default()
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct EvmContract { pub address: Address, pub evm_extra_wei_decimals: i8 }

#[repr(C, align(8))]
pub struct TokenInfo { pub head: [u8; 0x48], pub sz_decimals: u8, pub wei_decimals: u8, pub pad: [u8; 6], pub spots: Vec<u64>, pub mid: [u8; 0x12c - 0x68], pub evm_contract: Option<EvmContract>, pub deployer: Option<Address>, pub tail: u8 }

#[repr(C)]
pub struct Sc {
    pub native_token: Option<u64>,
    pub pairs: Vec<crate::genesis::Pair>,
    pub tokens: Vec<TokenInfo>,
    pub pad1: [u8; 0x370 - 0x40],
    pub user_states: IndexMap<Address, UserSpot>,
}

#[repr(C)]
pub struct Exch {
    pub pad0: [u8; 0x80],
    pub sc: Sc,
    pub pad1: [u8; 0x14d8 - 0x80 - std::mem::size_of::<Sc>()],
    pub totals: IndexMap<Address, Totals>,
    pub pad2: [u8; 0x4dd8 - 0x14d8 - 0x48],
    pub usdc_evm_locked: u64,
}

#[repr(u16)]
pub enum Error { Msg(&'static str) = 0xee, Other(u64) = 0x1a1 }
pub type Outcome = Result<(), Error>;

impl Sc {
    #[inline]
    fn system_address(&self, token: u64) -> Address {
        if self.native_token == Some(token) {
            Address([0x22; 20])
        } else {
            let mut a = [0u8; 20];
            a[0] = 0x20;
            a[12..].copy_from_slice(&token.to_be_bytes());
            Address(a)
        }
    }
    #[inline]
    fn total(&self, user: &Address, token: u64) -> u64 {
        self.user_states.get(user).unwrap_or(&EMPTY_USER).balance(token).total
    }
}

/// Stand-in for SpotBalance::apply_delta 0x3bfa910 (direct callee, body not modelled).
#[inline(never)]
pub(crate) fn apply_delta(sc: &mut Sc, user: Address, token: u64, debit: bool, amount: u64, ntl: u64) {
    black_box((sc as *mut Sc, &user, token, debit, amount, ntl));
}

/// Stand-in for spot_hold_fits_total 0x3bf4fa0 (GOT callee).
#[inline(never)]
pub fn hold_fits_total(sc: &Sc, user: Address, token: u64, wei: u64) -> bool {
    black_box((sc as *const Sc, &user, token, wei));
    black_box(true)
}

impl Exch {
    #[inline(never)]
    pub fn set_usdc_evm_contract(&mut self, addr: Address) -> Outcome {
        let sys = self.sc.system_address(0);
        let zero = Address([0; 20]);
        if addr != zero {
            let _usdc = self.sc.tokens.first().unwrap();
            for t in self.sc.tokens.iter() {
                if let Some(c) = t.evm_contract {
                    if c.address == addr {
                        return Err(Error::Msg("Address is already used as EVM contract"));
                    }
                }
            }
            if self.usdc_evm_locked != 0 {
                return Err(Error::Msg("must unset usdc evm contract first"));
            }
            let bal = self.sc.total(&sys, 0);
            self.sc.tokens.first_mut().unwrap().evm_contract = Some(EvmContract { address: addr, evm_extra_wei_decimals: -2 });
            self.totals.entry(sys).or_default();
            apply_delta(&mut self.sc, sys, 0, true, bal, 0);
            apply_delta(&mut self.sc, Address([0; 20]), 0, false, bal, 0);
            apply_delta(&mut self.sc, sys, 0, false, i64::MAX as u64, 0);
            self.usdc_evm_locked = i64::MAX as u64;
        } else {
            if !hold_fits_total(&self.sc, sys, 0, self.usdc_evm_locked) {
                return Err(Error::Msg("unable to unset usdc evm contract"));
            }
            self.totals.entry(sys).or_default();
            apply_delta(&mut self.sc, sys, 0, true, self.usdc_evm_locked, 0);
            self.usdc_evm_locked = 0;
        }
        Ok(())
    }
}

pub fn anchor_ev(e: &mut Exch) {
    black_box(e.set_usdc_evm_contract(black_box(Address([9; 20]))));
    black_box(e.sc.total(black_box(&Address([3; 20])), black_box(4)));
    black_box(hold_fits_total(&e.sc, black_box(Address([4; 20])), black_box(1), black_box(2)));
    apply_delta(&mut e.sc, black_box(Address([5; 20])), black_box(2), black_box(false), black_box(3), black_box(4));
}
