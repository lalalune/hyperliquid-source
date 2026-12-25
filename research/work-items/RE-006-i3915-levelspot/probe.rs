// SPDX-License-Identifier: MIT
//! RE-006 #3915. Linux x86-64 #115, paired spot order removal.
//! Offline object probe only. Link contracts and opaque layouts in README.md.
//! Adapted from the MIT RE-006-i3915-levelperp packet. Spot returns both
//! terms and residual quantity to the release stage.
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::{offset_of, size_of};
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(p, layout.size(), flags(layout)) };
        }
    }
}
use event::*;
#[repr(C)]
pub struct Terms {
    lots: Option<u64>,
    parent: Option<u64>,
    pair: [u64; 2],
    children: Vec<u64>,
    kind: u64,
    aux: u64,
    linked: Option<Linked>,
    limit: u64,
    time: u64,
    reduce: bool,
    cloid: Option<[u8; 16]>,
    side: Dir,
}
#[repr(C)]
pub struct Trailing {
    t: Terms,
    trail: [u64; 4],
}
#[repr(C)]
pub struct Trigger {
    t: Terms,
    trigger: [u64; 3],
}
pub enum Waiting {
    Trailing(Trailing),
    Trigger(Trigger),
}
impl Waiting {
    fn terms(&self) -> &Terms {
        match self {
            Waiting::Trailing(x) => &x.t,
            Waiting::Trigger(x) => &x.t,
        }
    }
    fn into_terms(self) -> Terms {
        let value = std::mem::ManuallyDrop::new(self);
        // SAFETY: move the unique Terms out of its active variant once. The
        // enclosing value cannot drop again and both suffixes are plain words.
        unsafe { std::ptr::read(value.terms()) }
    }
}
#[repr(C)]
pub struct Order {
    prev: Option<usize>,
    next: Option<usize>,
    terms: Terms,
    priority: Option<u32>,
    size: u64,
    original: u64,
    oid: u64,
    user: User,
    position: bool,
    tif: u8,
}
pub enum Entry {
    Occupied(Order),
    Free(usize),
}
#[repr(C)]
pub struct Slab {
    entries: Vec<Entry>,
    free: [usize; 2],
}
pub enum Map<K, V> {
    Deque(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
#[repr(C)]
pub struct State {
    head: [u64; 4],
    pending: Map<u64, Waiting>,
    slots: BTreeSet<usize>,
}
#[repr(C)]
pub struct Key(u32, u64);
#[repr(C)]
pub struct Level {
    head: Option<usize>,
    links: [usize; 4],
    queue: VecDeque<[u64; 4]>,
    index: std::mem::ManuallyDrop<Map<Key, usize>>,
    tail: [u64; 2],
}
type Side = Map<i64, Level>;
type Users = Map<User, State>;
#[repr(C)]
pub struct Book {
    oid_map: [u64; 7],
    client_map: [u64; 9],
    slab: Slab,
    levels: [Side; 2],
    users: Users,
    unknown: u64,
    asset: usize,
    aggregate: u64,
}
#[repr(C)]
pub struct Metadata([u64; 9]);
#[repr(C)]
// Opaque extent through the spot ledger's user map and update receiver.
// Only the offsets of spot, metadata, the clock and rate are constrained.
pub struct Spot {
    prefix: [u64; 2],
    metadata: Metadata,
    storage: [u8; 0x600 - 0x58],
}
#[repr(C)]
pub struct World<const P: usize> {
    before: [u8; 0x60],
    clock: Clock,
    gap: [u8; 0x14],
    spot: Spot,
    between: [u8; 0xa58 - 0x680],
    additional: [u8; P],
    scalar: f64,
}
#[repr(C)]
pub struct Lookup([u64; 8]);
const _: () = {
    assert!(size_of::<Waiting>() == 0xd8);
    assert!(size_of::<Option<Waiting>>() == 0xd8);
    assert!(size_of::<Entry>() == 0x110);
    assert!(size_of::<Level>() == 0x80);
    assert!(size_of::<Order>() == 0x110);
    assert!(size_of::<Terms>() == 0xb8);
    assert!(size_of::<Event>() == 0x2c8);
    assert!(size_of::<Row>() == 0xa8);
    assert!(size_of::<State>() == 0x58);
    assert!(size_of::<Book>() == 0x120);
    assert!(size_of::<Option<Level>>() == 0x80);
    assert!(size_of::<Option<(Order, bool)>>() == 0x118);
    assert!(offset_of!(Terms, children) == 0x30 && offset_of!(Terms, kind) == 0x48);
    assert!(offset_of!(Terms, linked) == 0x58 && offset_of!(Terms, limit) == 0x90);
    assert!(offset_of!(Terms, side) == 0xb2);
    assert!(offset_of!(Order, terms) == 0x20 && offset_of!(Order, original) == 0xe8);
    assert!(offset_of!(Order, size) == 0xe0);
    assert!(offset_of!(Book, slab) == 0x80 && offset_of!(Book, levels) == 0xa8);
    assert!(offset_of!(Book, users) == 0xe8 && offset_of!(Book, asset) == 0x110);
    assert!(offset_of!(State, pending) == 0x20 && offset_of!(State, slots) == 0x40);
    assert!(offset_of!(Level, queue) == 0x30 && offset_of!(Level, index) == 0x50);
    assert!(offset_of!(Linked, legs) == 0);
    assert!(offset_of!(Linked, user) == 0x20);
    assert!(offset_of!(World<0>, spot) == 0x80);
    assert!(offset_of!(Spot, metadata) == 0x10);
    assert!(offset_of!(World<0>, scalar) == 0xa58);
    assert!(offset_of!(World<0xb70>, scalar) == 0x15c8);
};
// Give the direct-call boundaries private Rust symbols. These adapters
// forward the actual arguments, with opaque helpers unresolved in this probe.
// SAFETY: a link would require implementations of the documented contracts,
// matching compiler ABIs, valid returns, lifetimes and ownership transfers.
macro_rules! boundary {
    ($($name:ident ( $($a:ident : $t:ty),*) $(-> $v:ty)?;)*) => {
        mod external {
          use super::*;
          unsafe extern "Rust" {
            $(pub fn $name($($a:$t),*) $(-> $v)?;)*
            pub fn tracker(t:&mut [u64;9],u:User,id:u64);
            pub fn release(m:&mut Spot,u:&User,asset:usize,side:Dir,px:u64,n:u64);
          }
        }
        $(
          #[inline(never)]
          fn $name($($a:$t),*) $(-> $v)? { unsafe {external::$name($($a),*)} }
        )*
    };
}
boundary! {
    orphan(b:&mut Book,u:&User,id:u64);
    detach(b:&mut Book,u:User,id:u64);
    unparent(b:&mut Book,u:User,id:u64);
    entry(users:&mut Users,u:User)->Lookup;
    state_slot(e:Lookup,u:&User,i:&usize)->*mut State;
    state_wait(e:Lookup)->*mut State;
    take(m:&mut Map<u64,Waiting>,id:&u64)->Option<Waiting>;
    remove_oid(m:&mut [u64;7],id:&u64)->Option<usize>;
    waiting(b:&Book,t:&Waiting,u:User,id:u64,m:&Metadata)->Row;
    resting(b:&Book,t:&Order,m:&Metadata)->(Row,Option<u32>);

    maintain(l:&mut Level,time:Clock,scalar:f64,slab:&mut Slab);
    unlink(s:&mut Slab,i:usize,asset:usize,out:&mut Journal,aggregate:&mut u64,level:Option<&mut Level>)->Option<(Order,bool)>;
    prune(l:&mut Side,p:&i64)->Option<Level>;
    remove_index(set:&mut BTreeSet<usize>,i:&usize)->bool;
    counter0(w:&mut World<0>,u:User,asset:usize,k:u64);
    counter1(w:&mut World<0xb70>,u:User,asset:usize,k:u64);
}
#[inline(always)]
fn level<'a>(s: &'a mut Side, k: &i64) -> Option<&'a mut Level> {
    match s {
        Map::Deque(d) => search(d, k)
            .ok()
            .and_then(|i| d.get_mut(i).map(|p| &mut p.1)),
        Map::Tree(t) => t.get_mut(k),
    }
}
#[inline(always)]
fn remove<const P: usize>(
    b: &mut Book,
    oid: u64,
    u: &User,
    w: &mut World<P>,
    out: &mut Journal,
    why: u8,
    dec: fn(&mut World<P>, User, usize, u64),
) -> Option<(Terms, u64)> {
    let user = *u;
    let id = oid;
    orphan(b, u, id);
    detach(b, *u, id);
    unparent(b, *u, id);
    // SAFETY: the entry helper contract grants unique access to a live State.
    let s = unsafe { &mut *state_wait(entry(&mut b.users, *u)) };
    let (i, levels, key, kind);
    let (order, empty) = {
        let pending = take(&mut s.pending, &id);
        // Test before moving the waiting value. This separates the transient
        // owner of its linked allocation from the subsequent slab lookup.
        if pending.is_some() {
            let v = pending.unwrap();
            let row = waiting(b, &v, *u, id, &w.spot.metadata);
            let linked = v.terms().linked.clone();
            out.push(Event::Change(Change::Cancel(Cancellation {
                clock: w.clock,
                row,
                linked,
                user: *u,
                reason: why,
            })));
            unsafe { external::tracker(&mut b.client_map, *u, id) };
            dec(w, user, b.asset, v.terms().kind);
            return Some((v.into_terms(), 0));
        }
        i = remove_oid(&mut b.oid_map, &id)?;
        unsafe { external::tracker(&mut b.client_map, *u, id) };
        let Entry::Occupied(t) = b.slab.entries.get(i)? else {
            return None;
        };
        let px = i64::try_from(t.terms.limit).unwrap();
        let side = t.terms.side;
        kind = t.terms.kind;
        key = match side {
            Dir::NegativeKey => -px,
            Dir::PositiveKey => px,
        };
        levels = &mut b.levels[side as usize];
        let hit = level(levels, &key).map(|l| {
            maintain(l, w.clock, w.scalar, &mut b.slab);
            l
        });
        let result = unlink(&mut b.slab, i, b.asset, out, &mut b.aggregate, hit);
        // The Some arm returned. End the None temporary here, including its
        // cleanup scope, before pruning a level or formatting the resting row.
        std::mem::forget(pending);
        result?
    };
    if empty {
        prune(levels, &key);
    }
    let (row, _) = resting(b, &order, &w.spot.metadata);
    let linked = order.terms.linked.clone();
    out.push(Event::Change(Change::Cancel(Cancellation {
        clock: w.clock,
        row,
        linked,
        user,
        reason: why,
    })));
    // SAFETY: as above, this re-lookup happens after the first borrow ends.
    let s = unsafe { &mut *state_slot(entry(&mut b.users, user), &user, &i) };
    if remove_index(&mut s.slots, &i) {
        dec(w, user, b.asset, kind);
    }
    Some((order.terms, order.size))
}
/// # Safety
/// Requires the external Rust helper contracts documented in README.md.
#[unsafe(no_mangle)]
pub unsafe fn low(
    b: &mut Book,
    id: u64,
    u: &User,
    w: &mut World<0>,
    out: &mut Journal,
    why: u8,
) -> bool {
    let Some((terms, remaining)) = remove(b, id, u, w, out, why, counter0) else {
        return false;
    };
    // The spot ledger receives scalars from moved terms and remaining quantity.
    // SAFETY: the caller supplies the external release contract.
    unsafe { external::release(&mut w.spot, u, b.asset, terms.side, terms.limit, remaining) };
    true
}
/// # Safety
/// Same contracts as low, with the extended world layout.
#[unsafe(no_mangle)]
pub unsafe fn high(
    b: &mut Book,
    id: u64,
    u: &User,
    w: &mut World<0xb70>,
    out: &mut Journal,
    why: u8,
) -> bool {
    let Some((terms, remaining)) = remove(b, id, u, w, out, why, counter1) else {
        return false;
    };
    // The spot ledger receives scalars from moved terms and remaining quantity.
    // SAFETY: the caller supplies the external release contract.
    unsafe { external::release(&mut w.spot, u, b.asset, terms.side, terms.limit, remaining) };
    true
}
#[inline(never)]
fn search(d: &VecDeque<(i64, Level)>, p: &i64) -> Result<usize, usize> {
    d.binary_search_by(|(k, _)| k.cmp(p))
}

impl Drop for Level {
    fn drop(&mut self) {
        // SAFETY: the private initialized index is still live and is dropped
        // exactly once here. Field drop glue then releases the queue.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.index) }
    }
}

// Keep the level drop glue separately addressable in this small archive.
#[unsafe(no_mangle)]
pub fn level_release() -> unsafe fn(*mut Level) {
    std::ptr::drop_in_place::<Level>
}

#[derive(Copy, Clone)]
#[repr(u8)]
pub enum Dir {
    NegativeKey,
    PositiveKey,
}
