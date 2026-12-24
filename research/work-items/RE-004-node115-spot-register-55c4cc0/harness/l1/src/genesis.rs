// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node 115 0x55c2510..0x55c2dac (2204 B, exchange layout A) and
//! 0x55c2db0..0x55c3676 (2246 B, layout B): one source over two exchange layouts.
//! Parse a decimal u64 string, call the spot genesis core (GOT 0x3bf5120), record one event per
//! (user, wei) entry of the returned L1Map, touch the user totals entry, then store a price into
//! the books of the token spots whose pair word +8 is zero. Names are inferences.
use crate::spot_meta::{L1Map, Sc};
use crate::{Address, Totals};
use indexmap::IndexMap;
use std::collections::{btree_map, vec_deque};
use std::hint::black_box;
use std::mem::size_of;
use std::num::ParseIntError;

#[derive(Clone, Copy, Default)]
pub struct Pair { pub base: u64, pub quote: u64, pub c: u64, pub d: u64 }

#[repr(u16)]
pub enum Error { Big([u8; 0x6e]) = 0, Parse(ParseIntError) = 0xbc, Msg(&'static str) = 0xee, E0ef = 0xef, Text(String) = 0x100, Text2(String, String) = 0x101, Ids(Vec<u64>) = 0x102, T3(String, u64) = 0x103, T4(Vec<String>) = 0x104, T5(u64, String) = 0x105, T6(String, String, String) = 0x106, T7(Vec<u64>, String) = 0x107, T8(Box<str>) = 0x108, T9(Vec<(String, u64)>) = 0x109, E152 = 0x152, E18f = 0x18f, Other(u64) = 0x1a1 }
pub type Outcome = Result<(), Error>;

#[derive(Clone, Copy, Default)]
pub struct H256(pub [u8; 32]);

#[repr(u32)]
pub enum TxCtx { Local, Block { index: u64, w: [u64; 3], height: u64 }, Replay }

pub struct Sink { pub on: bool }

pub struct Ledger { pub w: [u64; 8] }

#[repr(C)]
pub struct Book { pub head: [u8; 0x108], pub hl_px: u64, pub tail: [u64; 2] }

pub(crate) const POW10: [f64; 256] = {
    let mut t = [1.0f64; 256];
    let mut i = 1;
    while i < 256 {
        t[i] = t[i - 1] * 10.0;
        i += 1;
    }
    t
};

pub enum Event {
    Other { s: String, rest: [u64; 19] },
    E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16,
    Genesis { token: String, wei: f64 },
    E18, E19,
    DeployGas { token: String, wei: f64 },
}

pub enum L1Iter<K, V> { Small(vec_deque::IntoIter<(K, V)>), Large(btree_map::IntoIter<K, V>) }
impl<K, V> Iterator for L1Iter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self { L1Iter::Small(i) => i.next(), L1Iter::Large(i) => i.next() }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = L1Iter<K, V>;
    #[inline]
    fn into_iter(self) -> L1Iter<K, V> {
        match self { L1Map::Small(d) => L1Iter::Small(d.into_iter()), L1Map::Large(b) => L1Iter::Large(b.into_iter()) }
    }
}

pub struct Gen { pub balances: L1Map<Address, u64>, pub hl_px: u64 }

/// Stand-in for the spot genesis core 0x3bf5120 (GOT callee, body not modelled).
#[inline(never)]
pub fn genesis_core(sc: &mut Sc, no_hl: bool, token: u64, wei: u64, flag: bool, ledger: &mut Ledger) -> Result<Gen, Error> {
    if black_box(false) { panic!() }
    black_box((sc as *mut Sc, no_hl, token, wei, flag, ledger as *mut Ledger));
    black_box(Err(Error::Other(wei)))
}

/// Stand-in for the token name lookup 0x421b2e0 (GOT callee).
#[inline(never)]
pub fn token_name(token: u64, pairs: &Vec<Pair>) -> String {
    if black_box(false) { panic!() }
    black_box((token, pairs as *const Vec<Pair>));
    black_box(String::new())
}

/// Stand-in for the transaction hash 0x421dc00 (direct callee).
#[inline(never)]
pub(crate) fn tx_hash(chain: u8, height: u64, index: u64, sub: u64) -> H256 {
    if black_box(false) { panic!() }
    black_box((chain, height, index, sub));
    black_box(H256::default())
}

/// Stand-in for the event recorder 0x3fbb2a0 (GOT callee).
#[inline(never)]
pub fn record(sink: &Sink, users: Vec<Address>, time: chrono::NaiveDateTime, hash: H256, ev: Event) {
    if black_box(false) { panic!() }
    black_box((sink as *const Sink, &users, &time, &hash, &ev));
}

#[repr(C)]
pub struct ExA {
    pub tx: TxCtx,
    pub p0: [u8; 0x60 - 0x30],
    pub time: chrono::NaiveDateTime,
    pub p1: [u8; 0x80 - 0x6c],
    pub sc: Sc,
    pub p2: [u8; 0x5b0 - 0x80 - size_of::<Sc>()],
    pub burned: L1Map<u64, crate::qtys::Wei>,
    pub p2b: [u8; 0x968 - 0x5d0],
    pub totals: IndexMap<Address, Totals>,
    pub p3: [u8; 0xb9a - 0x9b0],
    pub chain: u8,
    pub sink: Sink,
    pub p4: [u8; 0xd88 - 0xb9c],
    pub ledger: Ledger,
    pub p5: [u8; 0x3a80 - 0xd88 - size_of::<Ledger>()],
    pub deploy_cfg: Option<crate::register::DeployCfg>,
    pub p5b: [u8; 0x3ad8 - 0x3ab8],
    pub books: Vec<Book>,
    pub p6: [u8; 0x3f08 - 0x3af0],
    pub staking: crate::register::Staking,
}

#[repr(C)]
pub struct ExB {
    pub tx: TxCtx,
    pub p0: [u8; 0x60 - 0x30],
    pub time: chrono::NaiveDateTime,
    pub p1: [u8; 0x80 - 0x6c],
    pub sc: Sc,
    pub p2: [u8; 0x7c0 - 0x80 - size_of::<Sc>()],
    pub sink: Sink,
    pub p3: [u8; 0x14d8 - 0x7c1],
    pub totals: IndexMap<Address, Totals>,
    pub p4: [u8; 0x170a - 0x1520],
    pub chain: u8,
    pub p5: [u8; 0x18f8 - 0x170b],
    pub ledger: Ledger,
    pub p6: [u8; 0x4648 - 0x18f8 - size_of::<Ledger>()],
    pub books: Vec<Book>,
}

macro_rules! genesis_impl {
    ($t:ty, $f:ident) => {
        impl $t {
            #[inline(never)]
            pub fn $f(&mut self, no_hl: bool, token: u64, max_supply: &str, flag: bool) -> Outcome {
                let wei = max_supply.parse::<u64>().map_err(Error::Parse)?;
                let Gen { balances, hl_px } = genesis_core(&mut self.sc, no_hl, token, wei, flag, &mut self.ledger)?;
                let name = token_name(token, &self.sc.pairs);
                for (user, amount) in balances {
                    let ev = Event::Genesis {
                        token: name.clone(),
                        wei: amount as f64 / POW10[self.sc.tokens.get(token as usize).unwrap().wei_decimals as usize],
                    };
                    record(
                        &self.sink,
                        vec![user],
                        self.time,
                        match self.tx {
                            TxCtx::Block { index, height, .. } => tx_hash(self.chain, height, index, 0),
                            _ => H256::default(),
                        },
                        ev,
                    );
                    self.totals.entry(user).or_default();
                }
                if hl_px != 0 {
                    for &i in &self.sc.tokens.get(token as usize).unwrap().spots {
                        if self.sc.pairs[i as usize].quote == 0 {
                            self.books.get_mut(i as usize).unwrap().hl_px = hl_px;
                        }
                    }
                }
                Ok(())
            }
        }
    };
}
genesis_impl!(ExA, deploy_genesis_a);
genesis_impl!(ExB, deploy_genesis_b);

pub fn anchor_gen(a: &mut ExA, b: &mut ExB) {
    black_box(a.deploy_genesis_a(black_box(true), black_box(1), black_box("12"), black_box(false)));
    black_box(b.deploy_genesis_b(black_box(false), black_box(2), black_box("34"), black_box(true)));
    black_box(tx_hash(black_box(1), black_box(2), black_box(3), black_box(4)));
}
