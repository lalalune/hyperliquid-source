// SPDX-License-Identifier: MIT
//! Static comparison probe. Opaque fields and helper signatures model the
//! accesses of this function only. Never link these declarations to the node.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};

#[derive(PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum Special {
    UsdtUsdcPx,
    NativePx,
}
#[derive(PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}
#[derive(PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum Key {
    Special(Special),
    Perp(usize, OracleKind),
}

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
#[repr(C)]
pub struct Oracle(Vec<[[u64; 4]; 3]>, [u64; 35], Map<usize, u64>);
pub struct Meta([u8; 96]);
#[repr(C)]
pub struct Request<'a>(Option<i64>, Key, u64, &'a Meta, u64, [u32; 3], u8);

use std::collections::BTreeSet;
#[cfg(not(test))]
extern "Rust" {
    fn external_evaluate(o: &mut [u64; 35], r: Request) -> Option<(bool, u8)>;
    #[track_caller]
    fn alert(code: u8);
}
#[inline(never)]
unsafe fn evaluate(o: &mut [u64; 35], r: Request) -> Option<(bool, u8)> {
    external_evaluate(o, r)
}
#[inline]
fn scaled_mark(mark: u64, i: usize, scale: &[i64]) -> Option<i64> {
    i64::try_from(mark).ok()?.checked_mul(*scale.get(i)?)
}
/// Safety: requires the same Rust ABI for the two opaque external functions.
#[no_mangle]
pub unsafe fn batch(
    o: &mut Oracle,
    now: &[u32; 3],
    flag: u8,
    rows: &[Vec<(usize, u64)>; 3],
    meta: &Meta,
    scale: Vec<i64>,
) -> BTreeSet<Key> {
    use OracleKind::*;
    let mut set = BTreeSet::new();
    let mut code = 12;
    let iter = [Spot, Mark, ExternalPerp]
        .into_iter()
        .zip(rows)
        .flat_map(|(kind, prices)| prices.iter().map(move |&(idx, px)| (kind, idx, px)));
    for (kind, idx, px) in iter {
        if kind == Mark
            && match &o.2 {
                Map::Small(v) => v.binary_search_by(|(k, _)| k.cmp(&idx)).is_ok(),
                Map::Tree(m) => m.contains_key(&idx),
            }
        {
            continue;
        }
        let i = idx % 10000;
        let Some(row) = o.0.get(i) else { continue };

        let prior = match kind {
            Spot => row[0][0],
            Mark => row[1][0],
            ExternalPerp => row[2][0],
        };
        let scaled = scaled_mark(row[1][0], i, &scale);
        if let Some((active, status)) = evaluate(
            &mut o.1,
            Request(scaled, Key::Perp(idx, kind), prior, meta, px, *now, flag),
        ) {
            if active {
                set.insert(Key::Perp(idx, kind));
            }
            if status != 12 {
                code = status;
            }
        }
    }
    if code != 12 {
        alert(code);
    }
    set
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(batch as *const ());
    std::hint::black_box(evaluate as *const ());
}
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(test)]
use controls::{alert, external_evaluate};

#[cfg(test)]
mod controls {
    use super::*;
    use std::cell::RefCell;
    type Sample = (usize, OracleKind, u64, u64, Option<i64>);
    thread_local! {
       static SEEN: RefCell<Vec<Sample>> = const {RefCell::new(Vec::new())};
       static ALERTS: RefCell<Vec<u8>> = const {RefCell::new(Vec::new())};
    }
    pub fn external_evaluate(_: &mut [u64; 35], r: Request) -> Option<(bool, u8)> {
        let Key::Perp(idx, k) = r.1 else { panic!() };
        assert!(r.5 == [3, 2, 1] && r.6 == 5);
        SEEN.with_borrow_mut(|v| v.push((idx, k, r.2, r.4, r.0)));
        match r.4 {
            0 => None,
            1 => Some((false, 12)),
            2 => Some((true, 8)),
            _ => Some((true, 12)),
        }
    }
    pub fn alert(code: u8) {
        ALERTS.with_borrow_mut(|v| v.push(code))
    }
    #[test]
    fn signed_product() {
        let max = i64::MAX as u64;
        assert_eq!(scaled_mark(max, 0, &[1]), Some(i64::MAX));
        assert_eq!(scaled_mark(max + 1, 0, &[0]), None);
        assert_eq!(scaled_mark(max, 0, &[2]), None);
        assert_eq!(scaled_mark(1, 0, &[i64::MIN]), Some(i64::MIN));
        assert_eq!(scaled_mark(2, 0, &[i64::MIN]), None);
        assert_eq!(scaled_mark(0, 0, &[-4]), Some(0));
        assert_eq!(scaled_mark(1, 1, &[4]), None);
    }
    #[test]
    fn loop_routing() {
        use OracleKind::*;
        for map in [
            Map::Tree(BTreeMap::from([(10000, 1)])),
            Map::Small(VecDeque::from([(10000, 1)])),
        ] {
            let mut o = Oracle(vec![[[11; 4], [21; 4], [31; 4]]], [0; 35], map);
            let rows = [
                vec![(9999, 0), (10000, 2), (10000, 3)],
                vec![(10000, 2), (0, 1)],
                vec![(10000, 0), (0, 3)],
            ];
            let result = unsafe { batch(&mut o, &[3, 2, 1], 5, &rows, &Meta([0; 96]), vec![-3]) };
            assert!(result == BTreeSet::from([Key::Perp(10000, Spot), Key::Perp(0, ExternalPerp)]));
            assert!(
                SEEN.take()
                    == [
                        (10000, Spot, 11, 2, Some(-63)),
                        (10000, Spot, 11, 3, Some(-63)),
                        (0, Mark, 21, 1, Some(-63)),
                        (10000, ExternalPerp, 31, 0, Some(-63)),
                        (0, ExternalPerp, 31, 3, Some(-63))
                    ]
            );
            assert_eq!(ALERTS.take(), [8]);
            let empty = unsafe {
                batch(
                    &mut o,
                    &[3, 2, 1],
                    5,
                    &[vec![], vec![], vec![]],
                    &Meta([0; 96]),
                    vec![],
                )
            };
            assert!(empty.is_empty() && SEEN.take().is_empty() && ALERTS.take().is_empty());
        }
    }
}
