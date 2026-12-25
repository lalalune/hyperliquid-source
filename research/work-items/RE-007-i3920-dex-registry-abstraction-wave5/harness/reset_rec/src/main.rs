#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box;
use s2_deps::{L1Err, User};
use bole_deps::{BolePoolHeader, get_user_state, clear_user_state};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Token(pub u64);

#[derive(Clone, Copy)]
pub enum BalanceLoc { Spot, Perp(usize) }

#[derive(Clone, Copy)]
pub enum Kind {
    A,
    B(Option<(Token, u64)>),
    C,
}

pub enum Map {
    BTree(BTreeMap<Token, [u8; 176]>),
    Vec(VecDeque<(Token, [u8; 176])>),
}

pub enum MapKeysIter<'a> {
    BTree(btree_map::Keys<'a, Token, [u8; 176]>),
    Vec(vec_deque::Iter<'a, (Token, [u8; 176])>),
}

impl<'a> Iterator for MapKeysIter<'a> {
    type Item = &'a Token;
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            MapKeysIter::BTree(it) => it.next(),
            MapKeysIter::Vec(it) => it.next().map(|(k, _)| k),
        }
    }
}

impl Map {
    #[inline]
    pub fn keys(&self) -> MapKeysIter<'_> {
        match self {
            Map::BTree(m) => MapKeysIter::BTree(m.keys()),
            Map::Vec(v) => MapKeysIter::Vec(v.iter()),
        }
    }
}

#[repr(C)]
pub struct BolePool {
    pub hdr: BolePoolHeader,
    pub reserves: Map,
}

#[repr(C)]
pub struct Clearinghouse {
    pub pad0: [u8; 0x50],
    pub pdi: usize,
    pub collateral_token: Token,
    pub pad1: [u8; 0x510 - 0x60],
}

#[repr(C)]
pub struct State {
    pub pad0: [u8; 0x670],
    pub bole: BolePool,
    pub pad1: [u8; 0x1330 - 0x670 - 0x78],
    pub perp_dexs: Vec<Clearinghouse>,
}

#[inline(never)]
pub fn transfer(
    s: &mut State,
    user: &User,
    token: Token,
    from: BalanceLoc,
    to: BalanceLoc,
    flag: Option<u64>,
) -> Result<u64, L1Err> {
    if black_box(false) { panic!() }
    black_box((s, user, token, from, to, flag));
    black_box(Ok(0))
}

#[inline(never)]
pub fn begin_abs(
    s: &mut State,
    user: &User,
    token: Token,
    loc: BalanceLoc,
    kind: Kind,
    f1: u8,
    f2: u8,
) {
    if black_box(false) { panic!() }
    black_box((s, user, token, loc, kind, f1, f2));
}

impl State {
    #[inline]
    fn get_ch(&self, pdi: usize) -> &Clearinghouse {
        self.perp_dexs.get(pdi).ok_or(L1Err::NoDex).unwrap()
    }
    #[inline(never)]
    pub fn reset_user(&mut self, user: &User) {
        let pdis: Vec<usize> = self.perp_dexs.iter().map(|ch| ch.pdi).collect();
        for pdi in pdis {
            let ch = self.get_ch(pdi);
            let token = ch.collateral_token;
            if let Err(e) = transfer(self, user, token, BalanceLoc::Perp(pdi), BalanceLoc::Spot, None) {
                drop(e);
            }
        }
        let tokens: Vec<Token> = self.bole.reserves.keys().copied().collect();
        for token in tokens {
            begin_abs(self, user, token, BalanceLoc::Spot, Kind::B(None), 2, 3);
        }
        let us = get_user_state(&mut self.bole.hdr, user);
        clear_user_state(us);
    }
}

#[inline(never)]
pub fn keep_ool(e1: L1Err, e2: L1Err) { drop(e1); drop(e2); }

fn main() {
    black_box(State::reset_user as *const ());
    black_box(keep_ool as *const ());
    black_box(transfer as *const ());
    black_box(begin_abs as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn reset_user_layout_matches_node115() {
        assert_eq!(size_of::<Clearinghouse>(), 0x510);
        assert_eq!(offset_of!(Clearinghouse, pdi), 0x50);
        assert_eq!(offset_of!(Clearinghouse, collateral_token), 0x58);
        assert_eq!(offset_of!(State, bole), 0x670);
        assert_eq!(offset_of!(BolePool, reserves), 0x58);
        assert_eq!(offset_of!(State, perp_dexs), 0x1330);
        assert_eq!(size_of::<L1Err>(), 112);
    }
}
