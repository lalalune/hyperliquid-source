// SPDX-License-Identifier: MIT
//! RE-004 #3908 node #115 distributor, ELF VA 0x4479590.
#![allow(dead_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::panic::Location;
type Address = [u8; 20];
#[repr(C)]
struct Route(Address, f64);
#[repr(C)]
struct Config {
    a: [u8; 0x70],
    deployer: Address,
    b: [u8; 0x99 - 0x84],
    recipient: Option<Address>,
}
#[repr(C)]
pub struct State {
    a: [u8; 0x378],
    mode: Option<Vec<u8>>,
    b: [u8; 0x4a0 - 0x390],
    config: Box<Config>,
    c: [u8; 0x4e0 - 0x4a8],
    rate: f64,
}
#[repr(C)]
pub struct Tracker {
    a: [u8; 0x48],
    routes: Rows,
    b: [u8; 0x98 - 0x68],
    last: Address,
    c: [u8; 0x178 - 0xac],
    total: i64,
}
enum Rows {
    Tree(BTreeMap<Address, f64>),
    Ring(VecDeque<Route>),
}
enum Iter<'a> {
    Tree(btree_map::Iter<'a, Address, f64>),
    Ring(vec_deque::Iter<'a, Route>),
}
impl<'a> Iterator for Iter<'a> {
    type Item = (&'a Address, &'a f64);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => tree_next(t),
            Self::Ring(v) => v.next().map(|r| (&r.0, &r.1)),
        }
    }
}
struct View<'a>(Iter<'a>);
impl<'a> Iterator for View<'a> {
    type Item = <Iter<'a> as Iterator>::Item;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}
fn routes(r: &Rows) -> View<'_> {
    View(match r {
        Rows::Tree(t) => Iter::Tree(t.iter()),
        Rows::Ring(v) => Iter::Ring(v.iter()),
    })
}
#[inline(never)]
fn tree_next<'a>(it: &mut btree_map::Iter<'a, Address, f64>) -> Option<(&'a Address, &'a f64)> {
    it.next()
}
#[cfg(not(test))]
extern "Rust" {
    fn report(n: usize, msg: &Location);
    fn commit(s: &mut State, k: Address, x: i64);
}
#[inline(never)]
fn credit(s: &mut State, k: Address, x: i64) {
    unsafe { commit(s, k, x) }
}
fn scale(x: i64, r: f64) -> i64 {
    hl_num::finite_clamp(r * x as f64, i64::MIN as f64, i64::MAX as f64) as i64
}
fn quantity_overflow() {
    unsafe { report(0, Location::caller()) }
}
fn accumulate(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        unsafe { report(0, Location::caller()) };
        x.saturating_add(y)
    })
}
fn add(x: i64, y: i64) -> i64 {
    x.checked_add(y).unwrap_or_else(|| {
        quantity_overflow();
        x.saturating_add(y)
    })
}
fn sub(x: i64, y: i64) -> i64 {
    x.checked_sub(y).unwrap_or_else(|| {
        quantity_overflow();
        x.saturating_sub(y)
    })
}
#[no_mangle]
pub fn dist(s: &mut State, a: i64, b: i64, t: &mut Tracker) {
    let sum = add(a, b);
    let mut left = sum;
    if s.mode.is_some() && a >= 0 && b >= 0 {
        credit(
            s,
            {
                let c = &*s.config;
                c.recipient.unwrap_or_else(|| c.deployer)
            },
            a,
        );
        left = b;
    }
    let last = if s.mode.is_some() { [0xfe; 20] } else { t.last };
    if s.mode.is_none() {
        let routed = left;
        for (&addr, &rate) in routes(&t.routes) {
            let x = scale(routed, rate);
            left = sub(left, x);
            credit(s, addr, x)
        }
    }
    credit(s, last, left);
    let y = scale(sum, s.rate);
    let lim = i64::MAX / 100;
    let delta = if y.abs() > lim { y.clamp(-lim, lim) } else { y };
    t.total = accumulate(t.total, delta);
}

// Only the independent tests supply implementations for the two external effects.
#[cfg(test)]
use tests::{commit, report};
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Debug, PartialEq)]
    enum Event {
        Pay(u8, i64),
        Overflow,
    }
    use Event::*;
    thread_local! {static LOG:RefCell<Vec<Event>>=const {RefCell::new(Vec::new())};}
    pub(super) unsafe fn commit(_: &mut State, k: Address, x: i64) {
        assert_eq!(k, [k[0]; 20]);
        LOG.with_borrow_mut(|v| v.push(Pay(k[0], x)));
    }
    pub(super) unsafe fn report(n: usize, _: &Location) {
        assert_eq!(n, 0);
        LOG.with_borrow_mut(|v| v.push(Overflow));
    }
    fn log() -> Vec<Event> {
        LOG.take()
    }
    fn setup() -> (State, Tracker) {
        (
            State {
                a: [0; 0x378],
                mode: None,
                b: [0; 0x110],
                config: Box::new(Config {
                    a: [0; 0x70],
                    deployer: [1; 20],
                    b: [0; 0x15],
                    recipient: None,
                }),
                c: [0; 0x38],
                rate: 0.5,
            },
            Tracker {
                a: [0; 0x48],
                routes: Rows::Tree(BTreeMap::new()),
                b: [0; 0x30],
                last: [9; 20],
                c: [0; 0xcc],
                total: 0,
            },
        )
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(State, mode), 0x378);
        assert_eq!(offset_of!(State, config), 0x4a0);
        assert_eq!(offset_of!(Config, recipient), 0x99);
        assert_eq!(offset_of!(State, rate), 0x4e0);
        assert_eq!(offset_of!(Tracker, routes), 0x48);
        assert_eq!(offset_of!(Tracker, last), 0x98);
        assert_eq!(offset_of!(Tracker, total), 0x178);
        assert_eq!((size_of::<Route>(), offset_of!(Route, 1)), (32, 24));
    }
    #[test]
    fn named() {
        let (mut s, mut t) = setup();
        s.mode = Some(vec![]);
        dist(&mut s, 0, 4, &mut t);
        assert_eq!(log(), [Pay(1, 0), Pay(254, 4)]);
        s.config.recipient = Some([7; 20]);
        dist(&mut s, 6, 2, &mut t);
        assert_eq!(log(), [Pay(7, 6), Pay(254, 2)]);
        for (a, b) in [(5, -2), (-3, 6)] {
            dist(&mut s, a, b, &mut t);
            assert_eq!(log(), [Pay(254, 3)]);
        }
        assert_eq!(t.total, 8);
    }
    #[test]
    fn original_sum() {
        let (mut s, mut t) = setup();
        t.routes = Rows::Tree([([8; 20], 0.5), ([2; 20], 0.25), ([3; 20], f64::NAN)].into());
        dist(&mut s, -12, 1, &mut t);
        assert_eq!(log(), [Pay(2, -2), Pay(3, 0), Pay(8, -5), Pay(9, -4)]);
        assert_eq!(t.total, -5);
    }
    #[test]
    fn wrapped() {
        let (mut s, mut t) = setup();
        let mut q = VecDeque::with_capacity(4);
        for i in 1..=4 {
            q.push_back(Route([i; 20], 0.5))
        }
        q.pop_front();
        q.push_back(Route([9; 20], f64::INFINITY));
        assert!(!q.as_slices().1.is_empty());
        t.routes = Rows::Ring(q);
        dist(&mut s, 2, 5, &mut t);
        assert_eq!(
            log(),
            [Pay(2, 3), Pay(3, 3), Pay(4, 3), Pay(9, 0), Pay(9, -2)]
        );
    }
    #[test]
    fn overflows() {
        let (mut s, mut t) = setup();
        t.total = i64::MAX;
        t.routes = Rows::Tree([([8; 20], -1.)].into());
        dist(&mut s, i64::MAX, 1, &mut t);
        assert_eq!(
            log(),
            [
                Overflow,
                Overflow,
                Pay(8, i64::MIN),
                Pay(9, i64::MAX),
                Overflow
            ]
        );
        assert_eq!(t.total, i64::MAX);
    }
    #[test]
    fn cap() {
        let lim = i64::MAX / 100;
        for (r, want) in [(0.5, lim), (-0.5, -lim), (f64::INFINITY, 0)] {
            let (mut s, mut t) = setup();
            s.rate = r;
            dist(&mut s, i64::MAX, 0, &mut t);
            assert_eq!(log(), [Pay(9, i64::MAX)]);
            assert_eq!(t.total, want);
        }
    }
    #[test]
    fn stop_after_payments() {
        let (mut s, mut t) = setup();
        s.rate = 1.;
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dist(
                &mut s,
                i64::MIN,
                0,
                &mut t
            )))
            .is_err()
        );
        assert_eq!(log(), [Pay(9, i64::MIN)]);
        assert_eq!(t.total, 0);
    }
}
