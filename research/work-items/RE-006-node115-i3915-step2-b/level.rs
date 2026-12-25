//! RE-006 #3915. Projection of the two spot unlink callers. MIT.
//! Reuse the P03 user, linked payload, map, slab and allocator definitions.
#![allow(dead_code)]
#[path = "../RE-006-node115-orderbook-p03-lifecycle/book.rs"]
mod lifecycle;
use lifecycle::{L1Map, Linked, Links, Side, Slab, User};
use std::{
    collections::VecDeque,
    mem::{offset_of, size_of},
};

// Terms +0x48 can carry the word 10. Do not constrain it to an Option tag.
#[repr(C)]
struct Terms {
    first: Option<u64>,
    links: Links,
    code: u64,
    other: u64,
    linked: Option<Linked>,
    price: i64,
    rest: [u8; 26],
    side: Side,
}
#[repr(C)]
struct Slot {
    prev: Option<usize>,
    next: Option<usize>,
    terms: Terms,
    priority: Option<u32>,
    size: u64,
    original: u64,
    oid: u64,
    user: User,
    position: bool,
}
#[repr(C)]
struct Trigger(Terms, [u64; 4]);
#[repr(C)]
struct Child(Terms, [u64; 3]);
enum Waiting {
    Long(Trigger),
    Short(Child),
}
impl Waiting {
    fn terms(&self) -> &Terms {
        match self {
            Self::Long(t) => &t.0,
            Self::Short(t) => &t.0,
        }
    }
    #[inline(always)]
    fn take(self) -> Terms {
        match self {
            Self::Long(t) => t.0,
            Self::Short(t) => t.0,
        }
    }
}
#[repr(C)]
struct Level {
    first: Option<usize>,
    fields: [u64; 14],
}
type Levels = L1Map<i64, Level>;
#[repr(C)]
struct State {
    first: [u64; 4],
    pending: L1Map<u64, Waiting>,
    active: [u64; 3],
}
#[repr(C)]
pub struct Book {
    ids: [u64; 7],
    clients: [u64; 9],
    slab: Slab<Slot>,
    sides: [Levels; 2],
    users: L1Map<User, State>,
    last: u64,
    asset: u64,
    total: u64,
}
#[repr(C)]
pub struct Context<const N: usize> {
    prefix: [u64; 12],
    clock: [u32; 3],
    pad: [u32; 5],
    holds: [u64; 2],
    meta: [u64; N],
    rate: f64,
}
// The row contents are supplied by separate builders. Only its extent is used here.
#[repr(C)]
struct Row([u64; 21]);
impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            row_cleanup(self);
        }
    }
}
impl Drop for Level {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            release_level(self);
        }
    }
}
#[repr(C)]
pub struct Cancellation {
    marker: u64,
    row: Row,
    linked: Option<Linked>,
    clock: [u32; 3],
    user: User,
    reason: u8,
}
#[repr(C, u64)]
pub enum Event {
    Removed(Cancellation) = 3,
    Other([u64; 88]) = 4,
}

const _: () = {
    assert!(size_of::<Terms>() == 0xb8 && offset_of!(Terms, linked) == 0x58);
    assert!(size_of::<Option<Waiting>>() == 0xd8 && size_of::<Slot>() == 0x110);
    assert!(offset_of!(Slot, size) == 0xe0 && offset_of!(Terms, side) == 0xb2);
    assert!(size_of::<Book>() == 0x120 && offset_of!(Book, sides) == 0xa8);
    assert!(size_of::<Level>() == 0x80 && offset_of!(Book, users) == 0xe8);
    assert!(size_of::<Event>() == 0x2c8 && 8 + offset_of!(Cancellation, reason) == 0x110);
    assert!(
        8 + offset_of!(Cancellation, linked) == 0xb8 && 8 + offset_of!(Cancellation, clock) == 0xf0
    );
    assert!(offset_of!(Context<679>, rate) == 0x15c8 && offset_of!(Context<313>, rate) == 0xa58);
};

// Preserve same-crate direct call boundaries. The external contracts are
// deliberately left undefined. Offline tests intercept these boundaries.
macro_rules! direct {
    ($name:ident ($($arg:ident: $ty:ty),*) -> $r:ty) => {
        #[no_mangle]
        #[inline(never)]
        unsafe fn $name($($arg:$ty),*) -> $r {
            unsafe extern "Rust" { #[link_name=concat!("contract_",stringify!($name))]
                fn implementation($($arg:$ty),*) -> $r; }
            unsafe { implementation($($arg),*) }
        }
    };
}
type Entry = [u64; 10];
type Users = L1Map<User, State>;
type Meta = u64;
direct!(orphan(b:&mut Book, u:&User, id:u64) -> ());
direct!(detach(b:&mut Book, u:User, id:u64) -> ());
direct!(unparent(b:&mut Book, u:User, id:u64) -> ());
direct!(entry(map:&mut Users, u:User) -> Entry);
direct!(ensure(e:Entry) -> *mut State);
direct!(ensure_active(e:Entry, u:&User, i:&usize) -> *mut State);
direct!(remove_waiting(map:&mut L1Map<u64,Waiting>, id:&u64) -> Option<Waiting>);
direct!(remove_id(ids:&mut [u64;7], id:&u64) -> (u64,usize));
direct!(search(m:&VecDeque<(i64,Level)>, key:&i64) -> Result<usize,usize>);
direct!(refresh(l:&mut Level, clock:[u32;3], rate:f64, slab:&Slab<Slot>) -> ());
direct!(unlink(s:&mut Slab<Slot>, i:usize, asset:u64, ev:&mut Vec<Event>, total:&mut u64, level:Option<&mut Level>) -> Option<(Slot,bool)>);
direct!(remove_level(m:&mut Levels, k:&i64) -> Option<Level>);

direct!(waiting_row(b:&Book, w:&Waiting, u:User, id:u64, m:&Meta) -> Row);
direct!(slot_row(b:&Book, s:&Slot, m:&Meta) -> (Row,Option<u32>));
direct!(remove_active(set:&mut [u64;3], i:&usize) -> bool);
direct!(count_large(c:&mut Context<679>, u:User, asset:u64, code:u64) -> ());
direct!(count_small(c:&mut Context<313>, u:User, asset:u64, code:u64) -> ());
direct!(clone_rows(v:&Vec<[u64;4]>) -> Vec<[u64;4]>);

unsafe extern "Rust" {
    fn row_cleanup(r: &mut Row);
    fn release_level(l: &mut Level);
    fn forget_client(c: &mut [u64; 9], u: User, id: u64);
    fn release(h: &mut [u64; 2], u: &User, asset: u64, side: Side, price: i64, size: u64);
}

fn event(row: Row, linked: Option<Linked>, clock: [u32; 3], user: User, reason: u8) -> Event {
    Event::Removed(Cancellation {
        marker: 1 << 63,
        row,
        linked,
        clock,
        user,
        reason,
    })
}

macro_rules! project {
    ($name:ident, $n:literal, $count:ident) => {
        /// SAFETY: requires all external helper contracts, in particular
        /// valid user-state pointers into the given user map.
        #[no_mangle]
        pub unsafe fn $name(
            b: &mut Book,
            id: u64,
            who: &User,
            ctx: &mut Context<$n>,
            events: &mut Vec<Event>,
            reason: u8,
        ) -> bool {
            let user = *who;
            orphan(b, who, id);
            detach(b, *who, id);
            unparent(b, *who, id);
            let state = &mut *ensure(entry(&mut b.users, *who));
            let mut size = 0;
            let terms = match remove_waiting(&mut state.pending, &id) {
                Some(w) => {
                    let row = waiting_row(b, &w, *who, id, &ctx.meta[0]);
                    let extra = w.terms().linked.as_ref().map(|x| Linked {
                        w18: x.w18,
                        user: x.user,
                        legs: x.legs.clone(),
                    });
                    events.push(event(row, extra, ctx.clock, *who, reason));
                    forget_client(&mut b.clients, *who, id);
                    $count(ctx, user, b.asset, w.terms().code);
                    Some(w.take())
                }
                None => {
                    let (1, index) = remove_id(&mut b.ids, &id) else {
                        return false;
                    };
                    forget_client(&mut b.clients, *who, id);
                    let Some(s) = b.slab.get(index) else {
                        return false;
                    };
                    let px = u64::try_from(s.terms.price).unwrap() as i64;
                    let code = s.terms.code;
                    let key = if s.terms.side == Side::A { -px } else { px };
                    let map = &mut b.sides[s.terms.side as usize];
                    let mut level = match map {
                        L1Map::Small(d) => search(d, &key)
                            .ok()
                            .and_then(|i| d.get_mut(i))
                            .map(|p| &mut p.1),
                        L1Map::Tree(t) => t.get_mut(&key),
                    };
                    if let Some(l) = level.as_deref_mut() {
                        refresh(l, ctx.clock, ctx.rate, &b.slab);
                    }
                    let Some((slot, empty)) =
                        unlink(&mut b.slab, index, b.asset, events, &mut b.total, level)
                    else {
                        return false;
                    };
                    if empty {
                        drop(remove_level(map, &key));
                    }
                    let row = slot_row(b, &slot, &ctx.meta[0]).0;
                    let extra = slot.terms.linked.as_ref().map(|x| Linked {
                        w18: x.w18,
                        user: x.user,
                        legs: clone_rows(&x.legs),
                    });
                    events.push(event(row, extra, ctx.clock, user, reason));
                    let state = &mut *ensure_active(entry(&mut b.users, user), &user, &index);
                    if remove_active(&mut state.active, &index) {
                        $count(ctx, user, b.asset, code);
                    }
                    size = slot.size;
                    Some(slot.terms)
                }
            };
            let Some(terms) = terms else { return false };
            release(&mut ctx.holds, who, b.asset, terms.side, terms.price, size);
            true
        }
    };
}
project!(large, 679, count_large);
project!(small, 313, count_small);
