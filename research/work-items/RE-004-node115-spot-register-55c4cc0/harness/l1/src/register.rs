// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node 115 0x55c4cc0..0x55c5524 (2148 B, exchange layout A): register a spot pair.
//! A base token that already has spots pays the deploy admission (0x55ba3c0); a first spot needs a validator or the zero
//! user with no token deployer, or the token deployer itself. Then the pair is registered (GOT 0x3c484f0), the price is
//! converted (GOT 0x421e9d0) and must be non-zero (else the pair and the token spot are popped again), the book is added
//! (0x591e620), and the admission charge is debited, burned and recorded. Names are inferences.
use crate::genesis::{record, token_name, tx_hash, Book, Error, Event, ExA, Pair, TxCtx, H256, POW10};
use crate::qtys::Wei;
use crate::spot_meta::{apply_delta, L1Map, Sc, TokenInfo};
use crate::Address;
use std::collections::{btree_map, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;

#[derive(Clone, Copy)]
pub enum Price { Auction(u64), Fixed(u64) }

#[repr(C)]
pub struct DeployCfg { pub price: Price, pub w: [u64; 4], pub gas_token: u64 }

pub struct Staking { pub w: [u64; 4] }

#[repr(C)]
pub struct Input<'a> { pub limit: Option<u64>, pub config: Option<&'a DeployCfg>, pub user: Address, pub special: bool, pub skip: bool }

pub enum L1Entry<'a, K, V> {
    Small { ring: &'a mut VecDeque<(K, V)>, at: Result<usize, usize>, key: K },
    Large(btree_map::Entry<'a, K, V>),
}

impl<K: Ord + Copy, V> L1Map<K, V> {
    /// foundation L1Map entry (0x4dc0cd0, direct callee).
    #[inline(never)]
    pub(crate) fn entry(&mut self, key: K) -> L1Entry<'_, K, V> {
        match self {
            L1Map::Small(ring) => {
                let at = ring.binary_search_by(|(k, _)| k.cmp(&key));
                L1Entry::Small { ring, at, key }
            }
            L1Map::Large(tree) => L1Entry::Large(tree.entry(key)),
        }
    }
}

impl<'a, K: Ord + Copy, V: Default> L1Entry<'a, K, V> {
    /// foundation Entry::or_default (0x4da6840, direct callee).
    #[inline(never)]
    pub(crate) fn or_default(self) -> &'a mut V {
        match self {
            L1Entry::Small { ring, at: Ok(i), .. } => &mut ring[i].1,
            L1Entry::Small { ring, at: Err(i), key } => {
                ring.insert(i, (key, V::default()));
                &mut ring[i].1
            }
            L1Entry::Large(e) => e.or_default(),
        }
    }
}

/// Stand-in for the deploy admission 0x55ba3c0 (direct callee; RE-010-node115-deploy-admission).
#[inline(never)]
pub(crate) fn guard(ex: &ExA, input: Input) -> Result<Option<(u64, u64, bool)>, Error> {
    if black_box(false) { panic!() }
    black_box((ex as *const ExA, &input));
    black_box(Ok(None))
}

/// Stand-in for staking is_active_validator 0x36c8430 (GOT callee).
#[inline(never)]
pub fn is_active_validator(s: &Staking, user: &Address) -> bool {
    if black_box(false) { panic!() }
    black_box((s as *const Staking, user));
    black_box(false)
}

/// Stand-in for spot registration 0x3c484f0 (GOT callee).
#[inline(never)]
pub fn register_pair(pairs: &mut Vec<Pair>, time: chrono::NaiveDateTime, tokens: [u64; 2]) -> Result<u64, Error> {
    if black_box(false) { panic!() }
    black_box((pairs as *mut Vec<Pair>, &time, &tokens));
    black_box(Err(Error::E152))
}

/// Stand-in for the price conversion 0x421e9d0 (GOT callee).
#[inline(never)]
pub fn px_to_int(px: u64, round: bool, decimals: u8) -> Result<u64, Error> {
    if black_box(false) { panic!() }
    black_box((px, round, decimals));
    black_box(Err(Error::E152))
}

/// Stand-in for the balance check 0x3bf4b00 (GOT callee).
#[inline(never)]
pub fn can_pay(sc: &Sc, user: Address, token: u64) -> bool {
    if black_box(false) { panic!() }
    black_box((sc as *const Sc, &user, token));
    black_box(true)
}

/// Stand-in for the book constructor 0x591e620 (direct callee, orderbook).
#[inline(never)]
pub(crate) fn add_book(books: &mut Vec<Book>, spot: u64, px: u64) {
    if black_box(false) { panic!() }
    black_box((books as *mut Vec<Book>, spot, px));
}

impl ExA {
    #[inline]
    fn token(&self, t: u64) -> &TokenInfo {
        self.sc.tokens.get(t as usize).unwrap()
    }

    #[inline(never)]
    pub fn register_spot(&mut self, user: &Address, tokens: &[u64; 2], px: u64) -> Result<u64, Error> {
        let base = tokens[0];
        let admission = if !self.token(base).spots.is_empty() {
            guard(self, Input { limit: None, config: self.deploy_cfg.as_ref(), user: *user, special: false, skip: false })?
        } else {
            if is_active_validator(&self.staking, user) || *user == Address([0; 20]) {
                if self.token(base).deployer.is_some() {
                    return Err(Error::E0ef);
                }
            } else if self.token(base).deployer != Some(*user) {
                return Err(Error::E0ef);
            }
            None
        };
        let spot = register_pair(&mut self.sc.pairs, self.time, *tokens)?;
        let pair = &self.sc.pairs[spot as usize];
        let decimals = self.token(pair.quote).wei_decimals - self.token(pair.base).sz_decimals;
        let r = px_to_int(px, true, decimals).and_then(|v| NonZeroU64::new(v).ok_or(Error::E152));
        let px = match r {
            Ok(px) => px,
            Err(_) => {
                self.sc.pairs.pop();
                self.sc.tokens.get_mut(base as usize).unwrap().spots.pop();
                return Err(Error::E152);
            }
        };
        add_book(&mut self.books, spot, px.get());
        if let Some((amount, gas_token, special)) = admission {
            let hash = match self.tx {
                TxCtx::Block { index, height, .. } => tx_hash(self.chain, height, index, 0),
                _ => H256::default(),
            };
            if !can_pay(&self.sc, *user, gas_token) {
                return Err(Error::E18f);
            }
            if !special {
                if let Some(cfg) = &mut self.deploy_cfg {
                    cfg.price = Price::Fixed(amount);
                }
            }
            apply_delta(&mut self.sc, *user, gas_token, true, amount, 0);
            *self.burned.entry(gas_token).or_default() += Wei(amount);
            record(
                &self.sink,
                vec![*user],
                self.time,
                hash,
                Event::DeployGas {
                    token: token_name(gas_token, &self.sc.pairs),
                    wei: amount as f64 / POW10[self.sc.tokens.get(gas_token as usize).unwrap().wei_decimals as usize],
                },
            );
        }
        Ok(spot)
    }
}

pub fn anchor_reg(a: &mut ExA) {
    black_box(a.register_spot(black_box(&Address([1; 20])), black_box(&[1, 0]), black_box(5)));
    black_box(*black_box(&mut L1Map::<u64, Wei>::Large(Default::default())).entry(black_box(3)).or_default());
}
