// RE-006 #3915. Project the preflight checks and result fields of two insertions.
#![allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
type Key = [u8; 20];
#[repr(C)]
pub struct State<const N: usize> {
    preceding: [u64; N],
    counts: L1Map<Key, u64>,
    gap: u64,
    limit: u64,
    total: u64,
}
#[repr(C)]
pub struct Book {
    preceding: [u64; 34],
    market: u64,
}
#[repr(C)]
pub struct Status {
    tag: u16,
    asset: u32,
    payload: [u64; 4],
}
fn asset_code(market: u64) -> u32 {
    match market {
        0..=9999 => market as u32,
        10000..=99_899_999 => market as u32 + 100_000,
        _ => u32::MAX,
    }
}
#[inline(always)]
fn preflight<const N: usize>(
    book: &Book,
    market: u64,
    user: &Key,
    state: &State<N>,
    response: &[u64; 4],
    out: &mut Status,
) -> bool {
    if book.market != market {
        out.tag = 0x67;
    } else if state.counts.get(user).is_some_and(|n| *n >= 10) {
        out.tag = 0xe0;
    } else if state.total >= state.limit {
        out.tag = 0xdf;
    } else if response[0] != (1 << 63) + 27 {
        out.tag = 0xc8;
        out.asset = asset_code(market);
        out.payload = *response;
    } else {
        return true;
    }
    false
}
macro_rules! layout {
    ($name:ident, $offset:expr) => {
        #[unsafe(no_mangle)]
        pub fn $name(
            book: &Book,
            market: u64,
            user: &Key,
            state: &State<{ $offset / 8 }>,
            response: &[u64; 4],
            out: &mut Status,
        ) -> bool {
            preflight(book, market, user, state, response, out)
        }
    };
}
layout!(wide, 0x15a8);
layout!(narrow, 0xa38);

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    fn variants<const N: usize>(tree: bool) -> usize {
        assert_eq!(offset_of!(State<N>, counts), N * 8);
        assert_eq!(offset_of!(State<N>, limit), N * 8 + 40);
        assert_eq!(offset_of!(State<N>, total), N * 8 + 48);
        assert_eq!(offset_of!(Book, market), 0x110);
        assert_eq!(offset_of!(Status, asset), 4);
        assert_eq!(offset_of!(Status, payload), 8);
        assert_eq!(size_of::<(Key, u64)>(), 32);
        let mut cases = 0;
        let key = |n: u8| {
            let mut k = [0x6b; 20];
            k[19] = n;
            k
        };
        for count in [None, Some(0), Some(9), Some(10), Some(u64::MAX)] {
            let mut rows = VecDeque::with_capacity(128);
            for _ in 0..100 {
                rows.push_back((key(0), 0));
            }
            let length = if tree { 80 } else { 48 };
            for n in 1..=length {
                if n != 40 {
                    rows.push_back((key(n), 20));
                } else if let Some(c) = count {
                    rows.push_back((key(n), c));
                }
                rows.pop_front();
            }
            rows.drain(..100 - usize::from(length) + usize::from(count.is_none()));
            assert!(!rows.as_slices().1.is_empty());
            let counts = if tree {
                L1Map::Large(BTreeMap::from_iter(rows))
            } else {
                L1Map::Small(rows)
            };
            let mut s = State {
                preceding: [0; N],
                counts,
                gap: 0,
                limit: 0,
                total: 0,
            };
            let sentinel = (1u64 << 63) + 27;
            for (market, code) in [
                (0, 0),
                (9999, 9999),
                (10000, 110000),
                (99_899_999, 99_999_999),
                (99_900_000, u32::MAX),
                (u64::MAX, u32::MAX),
            ] {
                for mismatch in [false, true] {
                    let book = Book {
                        preceding: [0; 34],
                        market: market ^ u64::from(mismatch),
                    };
                    for (total, limit) in [
                        (0, 0),
                        (8, 9),
                        (9, 9),
                        (10, 9),
                        (u64::MAX - 1, u64::MAX),
                        (u64::MAX, 0),
                    ] {
                        s.limit = limit;
                        s.total = total;
                        for first in [sentinel - 1, sentinel, sentinel + 1] {
                            let data = [first, 22, 33, 44];
                            let mut out = Status {
                                tag: 0,
                                asset: 77,
                                payload: [99; 4],
                            };
                            let ok = preflight(&book, market, &key(40), &s, &data, &mut out);
                            let expected =
                                match (mismatch, count, total.cmp(&limit), first == sentinel) {
                                    (true, _, _, _) => 0x67,
                                    (_, Some(10..), _, _) => 0xe0,
                                    (_, _, std::cmp::Ordering::Less, true) => 0,
                                    (_, _, std::cmp::Ordering::Less, false) => 0xc8,
                                    _ => 0xdf,
                                };
                            assert_eq!((ok, out.tag), (expected == 0, expected));
                            assert_eq!(
                                (out.asset, out.payload),
                                if expected == 0xc8 {
                                    (code, data)
                                } else {
                                    (77, [99; 4])
                                }
                            );
                            cases += 1;
                        }
                    }
                }
            }
        }
        cases
    }
    #[test]
    fn narrow_ring_and_tree() {
        assert_eq!(
            variants::<{ 0xa38 / 8 }>(false) + variants::<{ 0xa38 / 8 }>(true),
            2160
        );
    }
    #[test]
    fn wide_ring_and_tree() {
        assert_eq!(
            variants::<{ 0x15a8 / 8 }>(false) + variants::<{ 0x15a8 / 8 }>(true),
            2160
        );
    }
}
