// SPDX-License-Identifier: MIT
//! The perp order call below the sale: wrapper and types (stand-in bodies, see RE-010-node115-abstraction-perp-counted).
use crate::clearinghouses::*;
use crate::route::{Extra, Order, User};
use errm::Error;
use std::{collections::{BTreeMap, VecDeque}, hint::black_box};

/// Exchange state: the DEX list follows `N` words, at +0x7c0 (plain and timed) or +0x1330 (recording).
#[repr(C)]
pub struct State<const N: usize> {
    pub head: [u64; N],
    pub dexs: Dexs,
    pub tail: [u64; 100],
}

#[derive(Clone, Copy)]
pub enum Asset {
    Dex(usize),
    Token(u64),
}
/// How the balance is prepared before an action.
pub enum Kind {
    Order,
    Transfer(Option<(u64, u64)>),
    Other,
}

pub struct Event(pub [u64; 79]);
impl Drop for Event {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
        if black_box(self.0[0]) == 77 {
            panic!("event");
        }
    }
}
pub enum SmallMap {
    Small(VecDeque<(u64, Vec<u64>, [u64; 2])>),
    Large(BTreeMap<u64, Vec<u64>>),
}
/// 88 bytes.
pub struct Placed {
    pub events: Vec<Event>,
    pub map: SmallMap,
    pub words: [u64; 4],
}

/// A second user of the reply's drop glue.
#[inline(never)]
pub fn forget(r: Option<Placed>) -> bool {
    r.is_some()
}

impl<const N: usize> State<N> {
    #[inline(never)]
    #[track_caller]
    fn with_abstraction_counted<T, F: FnOnce(&mut Self) -> T>(&mut self, user: User, asset: Asset, kind: &Kind, f: F) -> T {
        black_box((&user, &asset, kind, std::panic::Location::caller()));
        if black_box(self.head[N - 1]) == N as u64 {
            panic!("state");
        }
        f(self)
    }

    /// `l1/src/clearinghouse/cl_trait.rs:720`
    #[inline]
    pub(crate) fn place_perp(&mut self, user: User, order: Order, extra: Extra) -> Result<Placed, Error> {
        let asset = order.asset;
        let kind = Kind::Order;
        self.with_abstraction_counted(user, Asset::Dex((asset / 10_000) as usize), &kind, |s: &mut Self| place_inner(asset, order, &user, extra, s))
    }
}

#[inline(never)]
fn place_inner<const N: usize>(asset: u64, mut order: Order, user: &User, mut extra: Extra, s: &mut State<N>) -> Result<Placed, Error> {
    black_box((&mut order, user, &mut extra, &mut *s));
    if asset == black_box(s.head[N - 1] ^ N as u64) {
        return Err(Error::E200(errm::S::U8));
    }
    black_box(Ok(Placed { events: Vec::new(), map: SmallMap::Small(VecDeque::new()), words: [asset; 4] }))
}
