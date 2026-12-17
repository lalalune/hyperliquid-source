#![forbid(unsafe_code)]
//! Extra records of listed tokens.

use std::collections::{btree_map, vec_deque};
use std::hint::black_box;

pub type Key = [u64; 2];

use crate::meta::{Extra, SpotMeta, TokenClass};

/// Ordered-map iterator step (`0x2391040`).
#[inline(never)]
fn next_token<'a>(tokens: &mut btree_map::Iter<'a, Key, usize>) -> Option<(&'a Key, &'a usize)> {
    tokens.next()
}

pub enum TokenIter<'a> {
    Ring(vec_deque::Iter<'a, (Key, usize)>),
    Tree(btree_map::Iter<'a, Key, usize>),
}

impl<'a> Iterator for TokenIter<'a> {
    type Item = (&'a Key, &'a usize);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            TokenIter::Ring(ring) => ring.next().map(|(key, token)| (key, token)),
            TokenIter::Tree(tree) => next_token(tree),
        }
    }
}

#[repr(C)]
pub struct Lookup<'a>(&'a SpotMeta);

/// Target `0x294cb00` (351 B).
#[inline(never)]
pub fn next_extra_294cb00(tokens: &mut TokenIter<'_>, lookup: &mut Lookup<'_>) -> Option<(usize, Extra)> {
    tokens
        .filter_map(|(_, &token)| {
            let meta = lookup.0;
            if meta.outcomes.class_of(token) != TokenClass::Plain {
                return None;
            }
            meta.token(token).extra.as_ref().map(|extra| (token, extra.copy()))
        })
        .next()
}

#[inline(never)]
pub fn anchor() {
    black_box(next_extra_294cb00 as fn(&mut TokenIter<'_>, &mut Lookup<'_>) -> Option<(usize, Extra)>);
}
