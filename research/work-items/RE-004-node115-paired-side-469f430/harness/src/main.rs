#![forbid(unsafe_code)]

use core::hint::black_box;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicUsize, Ordering};
use dep_conv::{opposite, Classes, Error, Meta};
use smap::SmallMap;

#[repr(C)]
pub struct Book {
    pub prefix: [u8; 168],
    pub sides: [SmallMap<i64, [u64; 16]>; 2],
    pub tail: [u8; 56],
}

#[repr(C)]
pub struct Books(pub Vec<Book>);

impl Books {
    #[inline]
    pub fn get(&self, i: usize) -> &Book {
        &self.0[i]
    }
}

#[repr(C)]
pub struct Side(pub [usize; 3], pub AtomicUsize);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SideMap<T>(pub [T; 2]);

impl<T> SideMap<T> {
    #[inline]
    pub fn map<U>(self, f: impl FnMut(T) -> U) -> SideMap<U> {
        let [a, b] = self.0;
        let mut f = f;
        SideMap([f(a), f(b)])
    }

    #[inline]
    pub fn flip(self) -> Self {
        let [a, b] = self.0;
        SideMap([b, a])
    }
}

impl<T, E> SideMap<Result<T, E>> {
    #[inline]
    pub fn transpose(self) -> Result<SideMap<T>, E> {
        let [a, b] = self.0;
        Ok(SideMap([a?, b?]))
    }
}

#[repr(C)]
pub struct Lookup<'a>(
    pub &'a Meta,
    pub &'a Books,
    pub &'a Option<usize>,
    pub &'a Classes,
);

fn px(key: &i64) -> Option<NonZeroU64> {
    NonZeroU64::new(key.unsigned_abs())
}

impl Book {
    #[inline]
    fn bbo(&self) -> SideMap<Option<NonZeroU64>> {
        SideMap([
            self.sides[0].first().and_then(|(k, _)| px(k)),
            self.sides[1].first().and_then(|(k, _)| px(k)),
        ])
    }
}

#[inline]
fn finish(
    l: &Lookup<'_>,
    book: &Book,
    pair: usize,
    i: bool,
) -> Result<SideMap<Option<NonZeroU64>>, Error> {
    let bbo = book.bbo();
    let eff = l.2.map_or(i, |p| p != pair);
    let out = if eff {
        bbo.map(|p| {
            p.map(|q| opposite(l.3, pair, q, l.0).map(|(_, v)| v))
                .transpose()
        })
        .transpose()?
        .flip()
    } else {
        bbo
    };
    Ok(out)
}

impl Lookup<'_> {
    #[inline(never)]
    pub fn side(&self, i: bool, row: &Side) -> Result<SideMap<Option<NonZeroU64>>, Error> {
        let meta = self.0;
        let tok = row.1.load(Ordering::Relaxed);
        let token = meta.tokens.get(tok).unwrap();
        let [pair] = token.pairs[..] else {
            return Err(Error::Invalid);
        };
        let book = self.1.get(pair);
        finish(self, book, pair, i)
    }
}

fn main() {
    let m = Meta {
        pairs: Vec::new(),
        tokens: Vec::new(),
        gap: [0; 3],
    };
    let books = Books(Vec::new());
    let opt = black_box(None);
    let c = Classes([0; 4]);
    let l = Lookup(&m, &books, &opt, &c);
    let s = Side([0; 3], AtomicUsize::new(0));
    let _ = black_box(black_box(&l).side(black_box(false), black_box(&s)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use dep_conv::Token;

    fn mk_book(levels: [i64; 2], tree: bool) -> Book {
        Book {
            prefix: [0; 168],
            sides: levels.map(|n| {
                let entries = (n != 0).then_some((n, [0u64; 16])).into_iter();
                if tree {
                    SmallMap::Tree(entries.collect())
                } else {
                    SmallMap::Ring(entries.collect())
                }
            }),
            tail: [0; 56],
        }
    }

    fn mk_meta(pairs_per_token: &[&[usize]]) -> Meta {
        Meta {
            pairs: Vec::new(),
            tokens: pairs_per_token
                .iter()
                .map(|ps| Token {
                    prefix: [0; 80],
                    pairs: ps.to_vec(),
                    suffix: [0; 240],
                })
                .collect(),
            gap: [0; 3],
        }
    }

    #[test]
    fn layout_sizes_match_node115() {
        assert_eq!(core::mem::size_of::<Token>(), 344);
        assert_eq!(core::mem::size_of::<Book>(), 288);
        assert_eq!(core::mem::offset_of!(Book, sides), 168);
        assert_eq!(core::mem::size_of::<Side>(), 32);
    }

    #[test]
    fn unflipped_ring_and_tree_bbo() {
        let m = mk_meta(&[&[0], &[1]]);
        let books = Books(vec![mk_book([-40, 60], false), mk_book([-75, 85], true)]);
        let opt = Some(0);
        let c = Classes([0; 4]);
        let l = Lookup(&m, &books, &opt, &c);
        assert_eq!(
            l.side(true, &Side([0; 3], AtomicUsize::new(0))),
            Ok(SideMap([NonZeroU64::new(40), NonZeroU64::new(60)]))
        );
        let opt_none = None;
        let l2 = Lookup(&m, &books, &opt_none, &c);
        assert_eq!(
            l2.side(false, &Side([0; 3], AtomicUsize::new(1))),
            Ok(SideMap([NonZeroU64::new(75), NonZeroU64::new(85)]))
        );
    }

    #[test]
    fn flipped_complement_swaps_sides() {
        let m = mk_meta(&[&[0]]);
        let books = Books(vec![mk_book([-99_999_945, 99_999_950], true)]);
        let opt = Some(1);
        let c = Classes([0; 4]);
        let l = Lookup(&m, &books, &opt, &c);
        assert_eq!(
            l.side(false, &Side([0; 3], AtomicUsize::new(0))),
            Ok(SideMap([NonZeroU64::new(50), NonZeroU64::new(55)]))
        );
    }

    #[test]
    fn invalid_pair_count_and_opposite_errors() {
        let m = mk_meta(&[&[], &[0, 1], &[0]]);
        let books = Books(vec![mk_book([-100_000_001, 100_000_000], false)]);
        let opt = None;
        let c = Classes([0; 4]);
        let l = Lookup(&m, &books, &opt, &c);
        assert_eq!(l.side(false, &Side([0; 3], AtomicUsize::new(0))), Err(Error::Invalid));
        assert_eq!(l.side(false, &Side([0; 3], AtomicUsize::new(1))), Err(Error::Invalid));
        // Bid error (Above) takes precedence over Ask error (Equal).
        assert_eq!(l.side(true, &Side([0; 3], AtomicUsize::new(2))), Err(Error::Above));
    }

    #[test]
    fn empty_book_returns_none_pair() {
        let m = mk_meta(&[&[0]]);
        let books = Books(vec![mk_book([0, 0], false)]);
        let opt = None;
        let c = Classes([0; 4]);
        let l = Lookup(&m, &books, &opt, &c);
        assert_eq!(
            l.side(true, &Side([0; 3], AtomicUsize::new(0))),
            Ok(SideMap([None, None]))
        );
    }
}
