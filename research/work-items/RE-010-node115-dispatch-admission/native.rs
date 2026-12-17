#![forbid(unsafe_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
type User = [u8; 20];
#[repr(C, align(8))]
pub struct Account {
    pub before: [u8; 0xa0],
    pub target: User,
}
pub enum Map {
    Small(VecDeque<(User, Account)>),
    Large(BTreeMap<User, Account>),
}
#[repr(C)]
pub struct Exchange {
    pub prefix: [u8; 0x90],
    pub spot: Spot,
    pub other: [u8; 0xa18 - 0x90 - 48],
    pub map: Map,
}
impl Map {
    #[inline(never)]
    fn locate(ring: &VecDeque<(User, Account)>, key: &User) -> Result<usize, usize> {
        ring.binary_search_by(|(k, _)| k.cmp(key))
    }
    fn get(&self, key: &User) -> Option<&Account> {
        match self {
            Map::Small(ring) => Self::locate(ring, key)
                .ok()
                .and_then(|i| ring.get(i))
                .map(|(_, v)| v),
            Map::Large(tree) => tree.get(key),
        }
    }
}
pub fn resolve(ctx: &Exchange, user: User) -> Option<User> {
    let copy = user;
    let first = ctx.map.get(&copy)?.target;
    Some(ctx.map.get(&first).map_or(first, |row| row.target))
}
#[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}
#[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq)]
pub enum Key {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    Explicit(bool),
}
#[repr(C)]
pub struct Spot {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
}
#[repr(C)]
pub struct Token {
    before: [u8; 16],
    mode: u32,
    other: u32,
    frozen: BTreeSet<User>,
    tail: [u8; 0x158 - 0x30],
}
impl Spot {
    fn frozen(&self, user: &User, token: usize) -> bool {
        let t = self.tokens.get(token).unwrap();
        t.mode == 1 && t.frozen.contains(user)
    }
    #[inline(never)]
    pub fn pair(&self, user: User, index: usize) -> bool {
        let pair = self.pairs[index];
        self.frozen(&user, pair[0]) || self.frozen(&user, pair[1])
    }
}
#[repr(u16)]
pub enum Error {
    First = 0,
    Frozen = 0x16e,
    Other([u128; 6]) = 417,
}
pub fn check_frozen(ctx: &Exchange, user: &User, keys: &BTreeSet<Key>) -> Result<(), Error> {
    for key in keys {
        match *key {
            Key::Market(Market::Spot(i)) if ctx.spot.pair(*user, i) => return Err(Error::Frozen),
            Key::Token(i) if ctx.spot.frozen(user, i) => return Err(Error::Frozen),
            _ => {}
        }
    }
    Ok(())
}
