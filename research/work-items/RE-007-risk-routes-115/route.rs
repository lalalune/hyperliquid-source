// SPDX-License-Identifier: MIT
//! RE-007 #3916. Independent Rust probe of the six node #115 spot order wrappers.
//! Build with a separate module for the reset operation and the route.
//! The external operations are ABI boundaries. Only the test build supplies them.
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::mem::{offset_of, size_of, MaybeUninit as M};
use std::panic::Location;

type User = [u8; 20];
type Loc = &'static Location<'static>;
const RESTRICTED: usize = if cfg!(wide) { 0x16e8 } else { 0xb78 };

#[repr(C)]
pub struct State {
    opaque: [u64; 18],
    pairs: Vec<[[u64; 2]; 2]>,
    body: [u8; 0x7bc - 168],
    enabled: bool,
    gap: [u8; RESTRICTED - 0x7bd],
    restricted: BTreeMap<User, ()>,
}

// A negative leading word skips the planner. The identity of the two
// non-owning variants is unknown. A present, zero-capacity vector is distinct.
pub enum Extra {
    Present(Inputs),
    Absent,
    Other(u64),
}
#[repr(C)]
pub struct Inputs {
    rows: Vec<Order>,
    other: Option<Vec<[u64; 4]>>,
    tail: M<[u64; 6]>,
}

#[repr(transparent)]
pub struct PlannedLots(u64);

#[repr(C)]
pub struct Row<Q, S> {
    size: Option<Q>,
    // The caller transfers these nine opaque bytes as 8 + 1. The planner
    // writes them as 1 + 8, so these are chunks, not field boundaries.
    attr_head: M<u64>,
    attr_tail: M<u8>,
    action: u8,
    meta: M<[u8; 6]>,
    price: u64,
    market: usize,
    side: S,
    flag: u8,
    client: u8,
    id: M<[u8; 16]>,
}
type Order = Row<u64, bool>;
type Planned = Row<PlannedLots, u8>;
type Replacement = Row<u64, u8>;
type Plan = Result<Result<(Planned, u64, u64, u64), u8>, u8>;

#[repr(u64)]
enum Descriptor {
    First([u64; 3]),
    Second([u64; 3]),
    Spot,
}
enum Who {
    First,
    User(User),
    Other(u64),
}

// Only the tag, the Borrow cause and the success payload's initial vector
// are identified here. Other variants model width and fallible destruction.
#[repr(u16, align(16))]
pub enum Failure {
    Other(String, [u64; 9]),
    Borrow(u8) = 0xf1,
    Rejected = 0x186,
    Last(String) = 0x1a1,
}
struct Event([u64; 81]);
impl Drop for Event {
    fn drop(&mut self) {
        unsafe { drop_event(self) }
    }
}
#[repr(C)]
pub struct Receipt {
    events: Vec<Event>,
    opaque: M<[u64; 9]>,
}
type Attempt = Result<Result<Receipt, Failure>, u8>;

#[cfg(not(separate))]
pub type Reply = Result<Receipt, Failure>;

// The separate hook forwards opaque contents. Use distinct input and output
// views so the tag/cause and remaining 109 bytes can be projected independently.
#[cfg(separate)]
#[repr(C, align(16))]
pub struct Reply {
    tag: u16,
    cause: M<u8>,
    tail: M<[u8; 109]>,
}
#[cfg(separate)]
#[repr(C, align(16))]
struct Feedback {
    tag: u16,
    cause: M<u8>,
    tail: M<[u8; 109]>,
}
#[cfg(all(prefixed, separate))]
type Outer = Result<Reply, Reply>;
#[cfg(all(prefixed, not(separate)))]
type Outer = Result<Reply, Failure>;
#[cfg(not(prefixed))]
type Outer = Result<Reply, std::convert::Infallible>;

#[cfg(not(test))]
extern "Rust" {
    fn prior(user: User, order: &Order, extra: &Extra, state: &mut State);
    fn borrow(order: &Order, user: User, state: &mut State) -> Plan;
    fn drop_event(event: &mut Event);
    #[cfg(not(separate))]
    fn report(code: u8, loc: Loc);
    #[cfg(separate)]
    fn guard(state: &mut State, who: &Who, reply: Attempt, loc: Loc) -> Feedback;
    fn place(state: &mut State, op: &mut dyn FnMut(&mut State) -> Attempt) -> Attempt;
    fn apply_borrow(
        extra: Extra,
        base: u64,
        quote: u64,
        order: Replacement,
        user: User,
        need: u64,
        state: &mut State,
    ) -> Attempt;
    fn ordinary(
        state: &mut State,
        user: User,
        tag: u64,
        token: u64,
        descriptor: Descriptor,
        op: &mut dyn FnMut(&mut State) -> Reply,
        loc: Loc,
    ) -> Outer;
    fn apply_order(order: Order, user: User, extra: Extra, state: &mut State, flag: u8) -> Reply;
}

// Preserve the observed direct Rust call boundaries. The dynamic adapters
// below are local to these unresolved helpers, outside every compared body.
#[inline(never)]
unsafe fn pre(u: User, o: &Order, e: &Extra, s: &mut State) {
    prior(u, o, e, s)
}
#[inline(never)]
unsafe fn plan(o: &Order, u: User, s: &mut State) -> Plan {
    borrow(o, u, s)
}
#[inline(never)]
fn adjust(s: &mut State, op: impl FnOnce(&mut State) -> Attempt) -> Attempt {
    let mut op = Some(op);
    unsafe { place(s, &mut |state| op.take().unwrap()(state)) }
}
#[inline(never)]
fn normal(
    s: &mut State,
    u: User,
    tag: u64,
    token: u64,
    d: Descriptor,
    op: impl FnOnce(&mut State) -> Reply,
    loc: Loc,
) -> Outer {
    let mut op = Some(op);
    unsafe {
        ordinary(
            s,
            u,
            tag,
            token,
            d,
            &mut |state| op.take().unwrap()(state),
            loc,
        )
    }
}

#[cfg(not(separate))]
#[inline(never)]
fn restrict(set: &mut BTreeMap<User, ()>, user: User) -> Option<()> {
    set.insert(user, ())
}
#[cfg(not(separate))]
mod reset_op {
    use super::*;
    #[track_caller]
    pub unsafe fn handle(s: &mut State, who: &Who, r: Attempt) -> Attempt {
        if r.is_err() {
            s.enabled = false;
            if let Who::User(u) = *who {
                let _ = restrict(&mut s.restricted, u);
            }
            report(9, Location::caller());
        }
        r
    }
}

#[cfg(separate)]
#[inline(never)]
unsafe fn reset(s: &mut State, u: &Who, r: Attempt, loc: Loc) -> Feedback {
    guard(s, u, r, loc)
}
#[cfg(separate)]
mod unmap {
    use super::*;
    pub unsafe fn feedback(s: &mut State, u: &User, r: Attempt, loc: Loc) -> Reply {
        let Feedback { tag, cause, tail } = {
            let who = Who::User(*u);
            reset(s, &who, r, loc)
        };
        if tag == 0x1a3 {
            Reply {
                tag: 0xf1,
                cause: M::new(12),
                tail: M::uninit(),
            }
        } else {
            Reply { tag, cause, tail }
        }
    }
}

mod routing {
    use super::*;

    /// # Safety
    /// All providers must implement these Rust ABI layouts, borrows, valid
    /// discriminants and ownership transfers. The production probe is unlinked.
    #[no_mangle]
    pub unsafe fn route(o: Order, u: User, e: Extra, s: &mut State) -> Reply {
        pre(u, &o, &e, s);
        let p = if matches!(e, Extra::Present(_)) {
            plan(&o, u, s).unwrap_or(Err(0))
        } else {
            Err(0)
        };
        let flag = match p {
            Ok((
                Row {
                    size,
                    attr_head,
                    attr_tail,
                    action,
                    meta,
                    price,
                    market,
                    side,
                    flag,
                    client,
                    id,
                },
                base,
                quote,
                need,
            )) => {
                let size = match size {
                    Some(PlannedLots(q)) => Some(q),
                    None => None,
                };
                let mut details = M::uninit();
                if action == 2 {
                    details = meta;
                }
                let mut selected = M::uninit();
                let client = if client == 1 {
                    selected = id;
                    1
                } else {
                    0
                };
                let order = Row {
                    size,
                    attr_head,
                    attr_tail,
                    action,
                    meta: details,
                    price,
                    market,
                    side,
                    flag,
                    client,
                    id: selected,
                };
                let r = adjust(s, move |s| apply_borrow(e, base, quote, order, u, need, s));
                #[cfg(separate)]
                return unmap::feedback(s, &u, r, Location::caller());
                #[cfg(not(separate))]
                {
                    let ret = reset_op::handle(s, &Who::User(u), r);
                    return ret.map_err(|_| Failure::Borrow(12))?;
                }
            }
            Err(b) => b,
        };
        let token = s.pairs[o.market][0][!o.side as usize];
        let r = normal(
            s,
            u,
            1,
            token,
            Descriptor::Spot,
            |s| apply_order(o, u, e, s, flag),
            Location::caller(),
        );
        #[cfg(all(prefixed, not(separate)))]
        return r.unwrap_or_else(Err);
        #[cfg(all(prefixed, separate))]
        return r.unwrap_or_else(|e| e);
        #[cfg(not(prefixed))]
        return r.unwrap();
    }
}
const _: () = {
    assert!(size_of::<Reply>() == 112 && size_of::<Attempt>() == 112);
    assert!(size_of::<Outer>() == if cfg!(prefixed) { 128 } else { 112 });
    assert!(size_of::<Plan>() == 96 && size_of::<Order>() == 72 && size_of::<Extra>() == 96);
    assert!(size_of::<Planned>() == 72 && size_of::<Replacement>() == 72);
    assert!(offset_of!(Order, market) == 40 && offset_of!(Order, side) == 48);
    assert!(
        offset_of!(Planned, action) == 25
            && offset_of!(Planned, client) == 50
            && offset_of!(Planned, id) == 51
    );
    assert!(
        offset_of!(State, pairs) == 144
            && offset_of!(State, enabled) == 0x7bc
            && offset_of!(State, restricted) == RESTRICTED
    );
};
#[cfg(not(test))]
fn main() {
    // Retain the forwarding entry points with their full argument lists.
    std::hint::black_box((
        routing::route as *const (),
        pre as *const (),
        plan as *const (),
    ));
    #[cfg(separate)]
    std::hint::black_box(reset as *const ());
    #[cfg(not(separate))]
    std::hint::black_box(restrict as *const ());
}
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(test)]
include!("fixtures.rs");
