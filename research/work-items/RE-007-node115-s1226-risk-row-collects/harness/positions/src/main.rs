// SPDX-License-Identifier: MIT
//! Collects the output rows of the positions of a user (0x5b87d90) through `find_map` (0x54400d0).
//! `Pos`, `Row`, `Source`, `Mode` and `L1Iter` follow RE-007-i3916-risk-position-find-map-54400d0; names are descriptive.
#![allow(dead_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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
    /// The body of the standard `Iterator::find_map`, without its `#[inline]`. The node keeps this function out of line;
    /// with the standard one, a program of this size inlines it.
    fn find_map<B, F: FnMut(Self::Item) -> Option<B>>(&mut self, mut f: F) -> Option<B> {
        use std::ops::ControlFlow;
        self.try_fold((), move |(), x| match f(x) { Some(b) => ControlFlow::Break(b), None => ControlFlow::Continue(()) }).break_value()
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

/// Stands for the row builder 0x514d080, which is only called here.
#[inline(never)]
pub fn position_row(
    mut pos: Pos,
    asset: u64,
    user: [u8; 20],
    source: &mut Source<'_>,
) -> Option<Row> {
    pos.a = pos.a.wrapping_add(1);
    black_box((pos, asset, user, source));
    black_box(None)
}

#[derive(Clone, Copy)]
pub enum Kind { OneWay }
/// The output row with its kind; one variant, so the row alone is stored.
pub struct AssetPosition { pub kind: Kind, pub position: Row }
#[inline(always)]
fn it<'a, 'b, 'c>(iter: L1Iter<'a, u64, Pos>, mode: &'b mut Mode<'c>, state: &'a Table, dex: &'a Table, user: &'a [u8; 20]) -> impl Iterator<Item = AssetPosition> + use<'a, 'b, 'c> {
    iter.filter_map(move |(&asset, &pos): (&u64, &Pos)| {
        if pos.szi == 0 { return None; }
        let mut src = match mode { Mode::Live(c) => Source::Live(c, state), Mode::Dex => Source::Dex(dex) };
        position_row(pos, asset, *user, &mut src)
    }).map(|position| AssetPosition { kind: Kind::OneWay, position })
}
#[inline(never)]
pub fn rows<'a, 'b, 'c>(iter: L1Iter<'a, u64, Pos>, mode: &'b mut Mode<'c>, state: &'a Table, dex: &'a Table, user: &'a [u8; 20]) -> Vec<AssetPosition> { it(iter, mode, state, dex, user).collect() }
fn main() {
    let m: BTreeMap<u64, Pos> = black_box(BTreeMap::new());
    let d: VecDeque<(u64, Pos)> = black_box(VecDeque::new());
    let state = black_box(Table(1));
    let dex = black_box(Table(2));
    let mut mode = black_box(Mode::Dex);
    let user = black_box([0u8; 20]);
    black_box(rows(L1Iter::Large(m.iter()), &mut mode, &state, &dex, &user));
    black_box(rows(L1Iter::Small(d.iter()), &mut mode, &state, &dex, &user));
}
