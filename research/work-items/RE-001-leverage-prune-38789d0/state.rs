// MIT. Build-only probe of the default-entry predicate in tree extraction.
mod jem;
#[allow(dead_code)]
mod meta;

use meta::{Leverage, PerpMeta, perp_default_leverage_420adb0 as default_leverage};
use std::{collections::BTreeMap, hint::black_box};

pub struct AssetEntry {
    pub leverage: Leverage,
    pub a: u64,
    pub middle: [u64; 3],
    pub b: u64,
    pub tail: u64,
}

type Tree = BTreeMap<u64, AssetEntry>;
const _: () = {
    assert!(size_of::<AssetEntry>() == 64);
    assert!(std::mem::offset_of!(AssetEntry, a) == 16);
    assert!(std::mem::offset_of!(AssetEntry, b) == 48);
};

fn pin<I: Iterator>(_: &I) {
    black_box(I::next as *const ());
}

pub fn retain(m: &mut Tree, meta: &PerpMeta, user: &[u8; 20]) {
    let mut keep = move |k: &u64, v: &mut AssetEntry| {
        // The captured context includes a word before the metadata pointer.
        let _user = *user;
        let current = v.leverage;
        if (v.a | if cfg!(tail) { v.tail } else { v.b }) != 0 {
            return true;
        }
        let same = |d: &Leverage| current == *d;
        !same(&default_leverage(*k as usize, meta))
    };
    let predicate = &mut keep;
    let mut it = m.extract_if(.., move |k, v| !predicate(k, v));
    pin(&it);
    while it.next().is_some() {}
}

fn main() {
    black_box(Tree::remove_entry::<u64> as *const ());
    black_box(retain as *const ());
}
