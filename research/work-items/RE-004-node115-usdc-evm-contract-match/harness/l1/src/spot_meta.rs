// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of the node #115 USDC EVM-contract setter twins:
//! `0x55c86c0..0x55c8c5f` (`Exch`, totals at `+0x14d8`, locked at `+0x4dd8`),
//! `0x55c8120..0x55c86bf` and `0x2c552f0..0x2c5588f` (`ExchCompact`, `+0x968` / `+0x4268`).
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
    fn default() -> Self {
        black_box(Self { balances: L1Map::Large(BTreeMap::new()), rest: [0; 6] })
    }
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
pub struct TokenInfo { pub head: [u8; 0x12c], pub evm_contract: Option<EvmContract>, pub tail: [u8; 0x16] }

#[repr(C)]
pub struct Sc {
    pub native_token: Option<u64>,
    pub pad0: [u64; 3],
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

#[repr(C)]
pub struct ExchCompact {
    pub pad0: [u8; 0x80],
    pub sc: Sc,
    pub pad1: [u8; 0x968 - 0x80 - std::mem::size_of::<Sc>()],
    pub totals: IndexMap<Address, Totals>,
    pub pad2: [u8; 0x4268 - 0x968 - 0x48],
    pub usdc_evm_locked: u64,
}

/// Stand-in 418-variant error enum placing `Msg(&'static str)` at tag `0xee` and `Ok(())` niche at `0x1a2`.
#[allow(dead_code)]
pub enum Error {
    Small(u8),
    E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32, E33, E34, E35, E36, E37, E38, E39, E40, E41, E42, E43, E44, E45, E46, E47, E48, E49, E50, E51, E52, E53, E54, E55, E56, E57, E58, E59, E60, E61, E62, E63, E64, E65, E66, E67, E68, E69, E70, E71, E72, E73, E74, E75, E76, E77, E78, E79, E80, E81, E82, E83, E84, E85, E86, E87, E88, E89, E90, E91, E92, E93, E94, E95, E96, E97, E98, E99, E100, E101, E102, E103, E104, E105, E106, E107, E108, E109, E110, E111, E112, E113, E114, E115, E116, E117, E118, E119, E120, E121, E122, E123, E124, E125, E126, E127, E128, E129, E130, E131, E132, E133, E134, E135, E136, E137, E138, E139, E140, E141, E142, E143, E144, E145, E146, E147, E148, E149, E150, E151, E152, E153, E154, E155, E156, E157, E158, E159, E160, E161, E162, E163, E164, E165, E166, E167, E168, E169, E170, E171, E172, E173, E174, E175, E176, E177, E178, E179, E180, E181, E182, E183, E184, E185, E186, E187, E188, E189, E190, E191, E192, E193, E194, E195, E196, E197, E198, E199, E200, E201, E202, E203, E204, E205, E206, E207, E208, E209, E210, E211, E212, E213, E214, E215, E216, E217, E218, E219, E220, E221, E222, E223, E224, E225, E226, E227, E228, E229, E230, E231, E232, E233, E234, E235, E236,
    Msg(&'static str),
    F0, F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12, F13, F14, F15, F16, F17, F18, F19, F20, F21, F22, F23, F24, F25, F26, F27, F28, F29, F30, F31, F32, F33, F34, F35, F36, F37, F38, F39, F40, F41, F42, F43, F44, F45, F46, F47, F48, F49, F50, F51, F52, F53, F54, F55, F56, F57, F58, F59, F60, F61, F62, F63, F64, F65, F66, F67, F68, F69, F70, F71, F72, F73, F74, F75, F76, F77, F78, F79, F80, F81, F82, F83, F84, F85, F86, F87, F88, F89, F90, F91, F92, F93, F94, F95, F96, F97, F98, F99, F100, F101, F102, F103, F104, F105, F106, F107, F108, F109, F110, F111, F112, F113, F114, F115, F116, F117, F118, F119, F120, F121, F122, F123, F124, F125, F126, F127, F128, F129, F130, F131, F132, F133, F134, F135, F136, F137, F138, F139, F140, F141, F142, F143, F144, F145, F146, F147, F148, F149, F150, F151, F152, F153, F154, F155, F156, F157, F158, F159, F160, F161, F162, F163, F164, F165, F166, F167, F168, F169, F170, F171, F172, F173, F174, F175, F176, F177, F178,
}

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
    fn token_info(tokens: &[TokenInfo]) -> &TokenInfo {
                 tokens.first().unwrap()
    }


    #[inline]
    fn token_info_mut(&mut self) -> &mut TokenInfo {
            self.tokens.first_mut().unwrap()
    }

    #[inline]
    fn user_state(&self, user: Address) -> &UserSpot {
        self.user_states.get(&user).unwrap_or(&EMPTY_USER)
    }

    #[inline]
    fn total(&self, user: Address, token: u64) -> u64 {
        self.user_state(user).balance(token).total
    }
}

/// Stand-in for `SpotBalance::apply_delta` (`0x3bfa910`, direct callee; body not modelled here).
#[inline(never)]
pub(crate) fn apply_delta(sc: &mut Sc, user: Address, token: u64, debit: bool, amount: u64, ntl: u64) {
    black_box((sc as *mut Sc, &user, token, debit, amount, ntl));
}

/// Stand-in for `spot_hold_fits_total` (`0x3bf4fa0`, GOT callee; body not modelled here).
#[inline(never)]
pub fn hold_fits_total(sc: &Sc, user: Address, token: u64, wei: u64) -> bool {
    black_box((sc as *const Sc, &user, token, wei));
    black_box(true)
}

macro_rules! impl_set_usdc_evm {
    ($ty:ty, $fn_name:ident) => {
        impl $ty {
            #[inline(never)]
            pub fn $fn_name(&mut self, addr: Address) -> Outcome {
                let sys = self.sc.system_address(0);
                let zero = Address(Default::default());
                if addr != zero {
                    'scan: {
                        let tokens = self.sc.tokens.as_slice();
                        let it = tokens.iter();
                        if it.len() != 0 {
                            for t in it {
                                if t.evm_contract.is_some_and(|c| c.address == addr) {
                                    break 'scan Err(Error::Msg("Address is already used as EVM contract"));
                                }
                            }
                            if self.usdc_evm_locked != 0 {
                                break 'scan Err(Error::Msg("must unset usdc evm contract first"));
                            }
                        }
                        let _usdc = Sc::token_info(tokens);
                        let bal = self.sc.total(sys, 0);
                        self.sc.token_info_mut().evm_contract = Some(EvmContract {
                            address: addr,
                            evm_extra_wei_decimals: -2,
                        });
                        self.totals.entry(sys).or_default();
                        apply_delta(&mut self.sc, sys, 0, true, bal, 0);
                        apply_delta(&mut self.sc, Address([0; 20]), 0, false, bal, 0);
                        apply_delta(&mut self.sc, sys, 0, false, i64::MAX as u64, 0);
                        self.usdc_evm_locked = i64::MAX as u64;
                        Ok(())
                    }
                } else if !hold_fits_total(&self.sc, sys, 0, self.usdc_evm_locked) {
                    Err(Error::Msg("unable to unset usdc evm contract"))
                } else {
                    self.totals.entry(sys).or_default();
                    apply_delta(&mut self.sc, sys, 0, true, self.usdc_evm_locked, 0);
                    self.usdc_evm_locked = 0;
                    Ok(())
                }
            }
        }
    };
}

impl_set_usdc_evm!(Exch, set_usdc_evm_contract);
impl_set_usdc_evm!(ExchCompact, set_usdc_evm_contract_compact);

pub fn anchor_ev(e: &mut Exch) {
    black_box(e.set_usdc_evm_contract(black_box(Address([9; 20]))));
    black_box(e.sc.total(black_box(Address([3; 20])), black_box(4)));
    black_box(hold_fits_total(&e.sc, black_box(Address([4; 20])), black_box(1), black_box(2)));
    apply_delta(&mut e.sc, black_box(Address([5; 20])), black_box(2), black_box(false), black_box(3), black_box(4));
}

pub fn anchor_ev_compact(e: &mut ExchCompact) {
    black_box(e.set_usdc_evm_contract_compact(black_box(Address([9; 20]))));
}
