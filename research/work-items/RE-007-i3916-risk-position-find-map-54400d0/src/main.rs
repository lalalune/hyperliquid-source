// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 `risk` FDE `0x54400d0..0x5440244`
//! (`372 B`): `<L1Iter<u64, Pos> as Iterator>::find_map` filtering non-zero
//! positions (`pos.szi != 0`) and selecting `Source::Live(cache, state)` vs
//! `Source::Dex(dex)` before invoking the position-row builder (`0x514d080`).
//!
//! Independently derived from static disassembly of node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//! All type and field names are descriptive stand-ins.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::mem::{offset_of, size_of};

/// 64-byte position snapshot (`szi` at `+0x10`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Pos {
    pub a: u64,
    pub b: u64,
    pub szi: i64,
    pub rest: [u64; 5],
}

/// 2-variant `u64` tag so `Option<Row>` places `None` at `2` (`cmp rbp, 2`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum RowTag {
    A = 0,
    B = 1,
}

/// 144-byte (`0x90`) position output row with `coin: String` at `+0x20`.
#[derive(Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Row {
    pub tag: RowTag,
    pub pad0: [u64; 3],
    pub coin: String,
    pub tail: [u64; 11],
}

pub struct Table(pub u64);
pub struct Cache(pub u64);

/// 16-byte source enum: `Live(&mut Cache, &Table)` uses non-null cache at `+0x00`
/// and `&Table` at `+0x08`; `Dex(&Table)` places the null niche (`0`) at `+0x00`
/// and `&Table` at `+0x08`.
pub enum Source<'a> {
    Live(&'a mut Cache, &'a Table),
    Dex(&'a Table),
}

#[repr(u8)]
pub enum Mode<'a> {
    Live(&'a mut Cache),
    Dex,
}

/// Two-variant iterator mirroring `#115` `L1Map::iter` (`Small` VecDeque niche tag `2`).
pub enum L1Iter<'a, K, V> {
    Large(btree_map::Iter<'a, K, V>),
    Small(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            L1Iter::Large(it) => it.next(),
            L1Iter::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

const _: () = {
    assert!(size_of::<Pos>() == 0x40);
    assert!(offset_of!(Pos, szi) == 0x10);
    assert!(size_of::<Row>() == 0x90);
    assert!(size_of::<Option<Row>>() == 0x90);
    assert!(offset_of!(Row, coin) == 0x20);
    assert!(size_of::<Source<'_>>() == 0x10);
};

#[inline(never)]
pub fn position_row(
    mut pos: Pos,
    asset: u64,
    user: [u8; 20],
    source: &mut Source<'_>,
) -> Option<Row> {
    pos.a = pos.a.wrapping_add(1);
    #[cfg(not(test))]
    {
        black_box((pos, asset, user, source));
        black_box(None)
    }
    #[cfg(test)]
    {
        let tag = match source {
            Source::Live(cache, state) => {
                cache.0 = cache.0.wrapping_add(state.0);
                RowTag::A
            }
            Source::Dex(dex) => {
                let _ = dex.0;
                RowTag::B
            }
        };
        if pos.szi == 0 {
            return None;
        }
        Some(Row {
            tag,
            pad0: [asset, u64::from(user[0]), pos.a],
            coin: String::new(),
            tail: [0; 11],
        })
    }
}

#[inline(never)]
fn take_fn<I: Iterator, B, F: FnMut(I::Item) -> Option<B>>(f: fn(&mut I, F) -> Option<B>) {
    black_box(f);
}

#[inline(never)]
pub fn find_next_position_row<'a, 'b, 'c>(
    iter: &mut L1Iter<'a, u64, Pos>,
    mode: &'b mut Mode<'c>,
    state: &'a Table,
    dex: &'a Table,
    user: &'a [u8; 20],
) -> Option<Row> {
    let mut f = move |(&asset, &pos): (&u64, &Pos)| {
        #[cfg(not(ctl_include_zero_szi))]
        if pos.szi == 0 {
            return None;
        }
        let mut src = match mode {
            Mode::Live(c) => Source::Live(c, state),
            Mode::Dex => Source::Dex(dex),
        };
        position_row(pos, asset, *user, &mut src)
    };
    fn force<I: Iterator, B, F: FnMut(I::Item) -> Option<B>>(i: &mut I, f: F) -> Option<B> {
        take_fn::<I, B, F>(Iterator::find_map);
        i.find_map(f)
    }
    force(iter, &mut f)
}

fn main() {
    let m: BTreeMap<u64, Pos> = black_box(BTreeMap::new());
    let d: VecDeque<(u64, Pos)> = black_box(VecDeque::new());
    let state = black_box(Table(1));
    let dex = black_box(Table(2));
    let mut mode = black_box(Mode::Dex);
    let user = black_box([0u8; 20]);
    let mut it1 = L1Iter::Large(m.iter());
    let mut it2 = L1Iter::Small(d.iter());
    let _ = black_box(find_next_position_row(&mut it1, &mut mode, &state, &dex, &user));
    let _ = black_box(find_next_position_row(&mut it2, &mut mode, &state, &dex, &user));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pos(szi: i64) -> Pos {
        Pos { a: 10, b: 20, szi, rest: [0; 5] }
    }

    #[test]
    fn skips_zero_szi_and_resolves_live_mode_on_small_vecdeque() {
        let mut d = VecDeque::new();
        d.push_back((1, pos(0)));
        d.push_back((2, pos(-500)));
        d.push_back((3, pos(750)));
        let state = Table(7);
        let dex = Table(99);
        let mut cache = Cache(100);
        let mut mode = Mode::Live(&mut cache);
        let user = [0x42u8; 20];
        let mut it = L1Iter::Small(d.iter());

        let r1 = find_next_position_row(&mut it, &mut mode, &state, &dex, &user).unwrap();
        assert_eq!(r1.tag, RowTag::A);
        assert_eq!(r1.pad0[0], 2);
        assert_eq!(r1.pad0[1], 0x42);

        let r2 = find_next_position_row(&mut it, &mut mode, &state, &dex, &user).unwrap();
        assert_eq!(r2.pad0[0], 3);
        assert!(find_next_position_row(&mut it, &mut mode, &state, &dex, &user).is_none());
        assert_eq!(cache.0, 114);
    }

    #[test]
    fn resolves_dex_mode_on_large_btreemap() {
        let mut m = BTreeMap::new();
        m.insert(10, pos(0));
        m.insert(20, pos(123));
        let state = Table(1);
        let dex = Table(2);
        let mut mode = Mode::Dex;
        let user = [0x99u8; 20];
        let mut it = L1Iter::Large(m.iter());

        let r = find_next_position_row(&mut it, &mut mode, &state, &dex, &user).unwrap();
        assert_eq!(r.tag, RowTag::B);
        assert_eq!(r.pad0[0], 20);
        assert!(find_next_position_row(&mut it, &mut mode, &state, &dex, &user).is_none());
    }

    #[test]
    fn empty_iterators_return_none() {
        let m: BTreeMap<u64, Pos> = BTreeMap::new();
        let d: VecDeque<(u64, Pos)> = VecDeque::new();
        let state = Table(1);
        let dex = Table(2);
        let mut mode = Mode::Dex;
        let user = [0u8; 20];
        assert!(find_next_position_row(&mut L1Iter::Large(m.iter()), &mut mode, &state, &dex, &user).is_none());
        assert!(find_next_position_row(&mut L1Iter::Small(d.iter()), &mut mode, &state, &dex, &user).is_none());
    }
}
