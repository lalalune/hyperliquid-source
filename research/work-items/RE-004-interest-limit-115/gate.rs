// SPDX-License-Identifier: MIT
//! Node #115 0x447ab80. Only the aggregate check and its control flow are
//! reconstructed here. Row filtering, the fold and clearing remain boundaries.
use std::collections::{BTreeMap, VecDeque};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Row = (usize, u64);

#[repr(C)]
pub struct Lists {
    spot: Vec<Row>,
    mark: Vec<Row>,
    external: Vec<Row>,
    source: u8,
    warnings: Vec<String>,
}

#[repr(C)]
pub struct State {
    prefix: [u8; 0x378],
    mode: Option<Vec<u8>>,
    gap: [u8; 0x478 - 0x390],
    cap: u64,
}

pub enum Prices {
    Tree(BTreeMap<usize, u64>),
    Ring(VecDeque<Row>),
}

// Compile-only Rust interfaces. The optional book reference is opaque.
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn retain_prices(l: &mut Lists, s: &State, b: &Option<&u64>);
    safe fn clear_marks(l: &mut Lists);
    safe fn total(s: &State, p: Prices) -> Option<i64>;
}
#[cfg(test)]
use tests::{clear_marks, retain_prices, total};

#[inline(never)]
fn filter(l: &mut Lists, s: &State, b: &Option<&u64>) {
    retain_prices(l, s, b)
}

#[inline(never)]
fn clear(l: &mut Lists) {
    clear_marks(l)
}

#[inline(never)]
fn marks(it: std::slice::Iter<'_, Row>) -> Vec<Row> {
    it.copied().collect()
}

#[inline(never)]
fn prices(mut v: Vec<Row>) -> Prices {
    v.sort_by_key(|r| r.0);
    v.dedup_by(|a, b| {
        if a.0 != b.0 {
            return false;
        }
        std::mem::swap(a, b);
        true
    });
    sorted(v)
}

#[inline(always)]
fn sorted(v: Vec<Row>) -> Prices {
    if v.len() > 64 {
        Prices::Tree(v.into_iter().collect())
    } else {
        let mut ring = VecDeque::from(v);
        ring.shrink_to_fit();
        Prices::Ring(ring)
    }
}

#[path = "l1/src/qtys/mod.rs"]
mod qtys;

#[unsafe(no_mangle)]
pub fn gate(s: &State, mut l: Lists, b: Option<&u64>) -> Lists {
    filter(&mut l, s, &b);
    if s.mode.is_some() {
        let cap = s.cap;
        let p = prices(marks(l.mark.iter()));
        if let Some(x) = total(s, p) {
            let y = hl_num::finite_clamp(0.1 * x as f64, i64::MIN as f64, i64::MAX as f64);
            if (y as i64) <= qtys::Cap(cap).signed() {
                return l;
            }
            let mut msg = format!(
                "Total open interest exceeded 10x of total open interest cap: total_open_interest={} total_open_interest_cap={}",
                x as f64 / 1_000_000.0, cap as i64 as f64 / 1_000_000.0
            );
            // Move ownership before any growth of the warning vector.
            l.warnings.push(std::mem::take(&mut msg));
        }
        clear(&mut l);
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    thread_local! {
        static FOLD: Cell<Option<i64>> = const { Cell::new(None) };
    }
    pub(super) fn retain_prices(l: &mut Lists, _: &State, b: &Option<&u64>) {
        assert_eq!(b.copied(), Some(42));
        l.mark.retain(|r| r.0 != 3);
        l.warnings.push("filtered".into());
    }
    pub(super) fn clear_marks(l: &mut Lists) {
        l.mark.clear();
        l.warnings.push("cleared".into());
    }
    pub(super) fn total(s: &State, p: Prices) -> Option<i64> {
        assert!(s.mode.is_some());
        let Prices::Ring(q) = p else { panic!() };
        assert_eq!(q, [(1, 4), (2, 7)]);
        FOLD.get()
    }
    fn run(enabled: bool, cap: u64, total: Option<i64>) -> Lists {
        FOLD.set(total);
        let s = State {
            prefix: [0; 0x378], mode: enabled.then(Vec::new), gap: [0; 0xe8], cap,
        };
        gate(&s, Lists {
            spot: vec![(1, 20)], mark: vec![(2, 5), (3, 9), (1, 4), (2, 7)],
            external: vec![], source: 7, warnings: vec![],
        }, Some(&42))
    }
    #[test]
    fn layout_and_order() {
        assert_eq!(std::mem::size_of::<Lists>(), 104);
        assert_eq!(std::mem::offset_of!(Lists, warnings), 0x50);
        assert_eq!(std::mem::offset_of!(State, cap), 0x478);
        let result = run(false, u64::MAX, Some(30));
        assert_eq!(result.mark, [(2, 5), (1, 4), (2, 7)]);
        assert_eq!(result.warnings, ["filtered"]);
    }
    #[test]
    fn absent_total_skips_cap_conversion() {
        let l = run(true, u64::MAX, None);
        assert!(l.mark.is_empty());
        assert_eq!(l.warnings, ["filtered", "cleared"]);
    }
    #[test]
    fn strict_after_scaling() {
        for v in [i64::MIN, -1, 0, 19, 20, 29] {
            let l = run(true, 2, Some(v));
            assert_eq!(l.mark.len(), 3);
            assert_eq!(l.warnings, ["filtered"]);
        }
        let l = run(true, 2, Some(30));
        assert!(l.mark.is_empty());
        assert_eq!(l.warnings, ["filtered",
            "Total open interest exceeded 10x of total open interest cap: total_open_interest=0.00003 total_open_interest_cap=0.000002", "cleared"]);
        assert_eq!(l.spot, [(1, 20)]);
    }
    #[test]
    fn rounded_product() {
        let rounded = 922_337_203_685_477_632;
        assert!(run(true, rounded - 1, Some(i64::MAX)).mark.is_empty());
        assert_eq!(run(true, rounded, Some(i64::MAX)).mark.len(), 3);
    }
    #[test]
    #[should_panic(expected = "TryFromIntError")]
    fn invalid_cap() {
        run(true, 1 << 63, Some(0));
    }
    #[test]
    fn unique_threshold() {
        for n in [64, 65] {
            let mut rows: Vec<_> = (0..n).map(|k| (k, 0)).collect();
            rows.push((1, 9));
            match prices(rows) {
                Prices::Tree(m) => assert_eq!((n, m.len(), m[&1]), (65, 65, 9)),
                Prices::Ring(q) => assert_eq!((n, q.len(), q[1].1), (64, 64, 9)),
            }
        }
    }
}
