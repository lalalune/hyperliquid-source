//! Price-pair writers for the two observed #115 layouts.
//! Only field offsets are known. The final per-state call is a stand-in.
mod l1map;
use l1map::L1Map;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Pair {
    pub first: f64,
    pub second: f64,
}

#[repr(C)]
struct Row {
    head: [u64; 7],
    pair: Pair,
    tail: [u64; 7],
}

#[derive(Clone, Copy)]
pub enum Kind {
    A,
    B,
    C,
    D,
}

macro_rules! layout {
    ($state:ident, $start:literal, $set:ident, $after:ident) => {
        #[repr(C)]
        pub struct $state {
            p0: [u8; $start],
            a: Pair,
            p1: [u8; 0x3dd0 - 0xbf0 - 16],
            c: Pair,
            p2: [u8; 0x3e88 - 0x3dd0 - 16],
            d: Pair,
            p3: [u8; 0x4058 - 0x3e88 - 16],
            map: L1Map<[u64; 22], Row>,
            p4: [u64; 2],
            b: Pair,
            tail: [u64; 8],
        }

        #[inline(never)]
        fn $after(st: &mut $state, kind: Kind) {
            black_box((st, kind as u8));
        }

        #[inline(never)]
        pub fn $set(st: &mut $state, kind: Kind, first: f64, second: f64) {
            let targets: Vec<&mut Pair> = match kind {
                Kind::A => vec![&mut st.a],
                Kind::B => std::iter::once(&mut st.b)
                    .chain(st.map.pairs_mut())
                    .collect(),
                Kind::C => vec![&mut st.c],
                Kind::D => vec![&mut st.d],
            };
            for p in targets {
                *p = Pair { first, second };
            }
            $after(st, kind);
        }
    };
}

layout!(St, 0xbf0, set_pair, recompute);
layout!(FullState, 0x1760, set_full, recompute_full);

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    #[test]
    fn observed_layouts() {
        assert_eq!(offset_of!(St, a), 0xbf0);
        assert_eq!(offset_of!(St, b), 0x4088);
        assert_eq!(offset_of!(St, c), 0x3dd0);
        assert_eq!(offset_of!(St, d), 0x3e88);
        assert_eq!(offset_of!(St, map), 0x4058);
        assert_eq!(offset_of!(FullState, a), 0x1760);
        assert_eq!(offset_of!(FullState, b), 0x4bf8);
        assert_eq!(offset_of!(FullState, c), 0x4940);
        assert_eq!(offset_of!(FullState, d), 0x49f8);
        assert_eq!(offset_of!(FullState, map), 0x4bc8);
        assert_eq!(offset_of!(Row, pair), 0x38);
        assert_eq!(size_of::<Row>(), 128);
        assert_eq!(size_of::<([u64; 22], Row)>(), 0x130);
    }

    const OLD: Pair = Pair {
        first: 7.0,
        second: -3.0,
    };

    fn rows(large: bool, count: usize) -> L1Map<[u64; 22], Row> {
        let rows = (0..count).map(|i| {
            (
                [i as u64; 22],
                Row {
                    head: [17; 7],
                    pair: OLD,
                    tail: [41; 7],
                },
            )
        });
        if large {
            L1Map::Large(rows.collect::<BTreeMap<_, _>>())
        } else {
            let mut deque = rows.collect::<VecDeque<_>>();
            if count > 1 {
                deque.rotate_left(1);
            }
            L1Map::Small(deque)
        }
    }

    fn bits(p: Pair) -> [u64; 2] {
        [p.first.to_bits(), p.second.to_bits()]
    }

    macro_rules! check {
        ($state:ident, $start:literal, $set:ident) => {
            for large in [false, true] {
                for count in [0, 1, 4, 5, 32] {
                    for kind in [Kind::A, Kind::B, Kind::C, Kind::D] {
                        let mut st = $state {
                            p0: [1; $start],
                            a: OLD,
                            p1: [2; 0x3dd0 - 0xbf0 - 16],
                            c: OLD,
                            p2: [3; 0x3e88 - 0x3dd0 - 16],
                            d: OLD,
                            p3: [4; 0x4058 - 0x3e88 - 16],
                            map: rows(large, count),
                            p4: [31; 2],
                            b: OLD,
                            tail: [23; 8],
                        };
                        let first = f64::from_bits(0x7ff8_0000_1234_5678);
                        let second: f64 = -0.0;
                        let expected = |i| {
                            if i == kind as usize {
                                [first.to_bits(), second.to_bits()]
                            } else {
                                bits(OLD)
                            }
                        };
                        $set(&mut st, kind, first, second);
                        for (i, field) in [st.a, st.b, st.c, st.d].into_iter().enumerate() {
                            assert_eq!(bits(field), expected(i));
                        }
                        for (i, bytes) in [st.p0.as_slice(), &st.p1, &st.p2, &st.p3]
                            .iter()
                            .enumerate()
                        {
                            assert!(bytes.iter().all(|&x| x == i as u8 + 1));
                        }
                        assert_eq!(st.p4, [31; 2]);
                        assert_eq!(st.tail, [23; 8]);
                        let mut keys = Vec::new();
                        for (key, row) in st.map.iter_mut() {
                            assert_eq!(*key, [key[0]; 22]);
                            keys.push(key[0]);
                            assert_eq!(bits(row.pair), expected(1));
                            assert_eq!(row.head, [17; 7]);
                            assert_eq!(row.tail, [41; 7]);
                        }
                        keys.sort_unstable();
                        assert_eq!(keys, (0..count as u64).collect::<Vec<_>>());
                    }
                }
            }
        };
    }
    #[test]
    fn compact_writes() {
        check!(St, 0xbf0, set_pair);
    }
    #[test]
    fn full_writes() {
        check!(FullState, 0x1760, set_full);
    }
}
