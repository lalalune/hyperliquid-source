// SPDX-License-Identifier: MIT
//! Specialize the map from RE-009-i3923-abci-rebuild-mixed-split for 40-byte rows.
include!("../RE-009-node115-abci-history-split-off/probe/alloc.rs");
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl L1Map<u64, [u8; 32]> {
    fn demote(&mut self) {
        if let Self::Large(tree) = self
            && tree.len() < 32
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }

    #[inline(never)]
    pub fn split_off(&mut self, key: &u64) -> Self {
        let mut tail = match self {
            Self::Small(rows) => {
                let at = ring::locate(rows, key);
                Self::Small(rows.split_off(at))
            }
            Self::Large(tree) => Self::Large(tree.split_off(key)),
        };
        self.demote();
        tail.demote();
        tail
    }
}

fn main() {
    std::hint::black_box(L1Map::<u64, [u8; 32]>::split_off as fn(_, _) -> _);
}

#[cfg(test)]
#[path = "../RE-009-i3923-abci-rebuild-mixed-split/cases.rs"]
mod cases;
