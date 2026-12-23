#![allow(dead_code)]
use core::hint::black_box;
use std::collections::BTreeSet;
use std::marker::PhantomData;
use std::sync::LazyLock;
use std::collections::{BTreeMap, VecDeque};
pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        #[link_name = "_rjem_malloc"] fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"] fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"] fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    #[inline]
    fn flags(align: usize, size: usize) -> i32 { if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 } }
    pub struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { match flags(l.align(), l.size()) { 0 => unsafe { malloc(l.size()) }, f => unsafe { mallocx(l.size(), f) } } }
        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) } }
    }
    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
}

pub type User = [u8; 20];
#[derive(Clone)]
pub struct Linked { pub w18: u64, pub user: User, pub legs: Vec<[u64; 4]> }
/// Tagged word pair at terms +0x20: code tests tag == 1 as a full word, so there are at least three variants. Names are inferred.
#[derive(Clone)]
pub enum Group { None, Peer(u64), Other(u64) }
#[derive(Clone)]
#[repr(C)] pub struct Links { pub parent: Option<u64>, pub group: Group, pub children: Vec<u64> }
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side { A = 0, B = 1 }
#[repr(C)]
pub struct Terms {
    pub w00: Option<u64>, pub links: Links, pub w48: Option<u64>, pub linked: Option<Linked>,
    pub limit_px: i64, pub b98: u64, pub reduce_only: bool, pub cloid: Option<[u8; 16]>, pub side: Side,
}
#[repr(C)]
pub struct BookOrder {
    pub prev: Option<usize>, pub next: Option<usize>, pub terms: Terms, pub wd8: u64, pub sz: u64, pub we8: u64, pub oid: u64,
    pub user: User, pub b10c: bool,
}
pub enum Entry<T> { Occupied(T), Vacant(usize) }
pub struct Slab<T> { pub entries: Vec<Entry<T>>, pub free: [u64; 2] }
impl<T> Slab<T> {
    #[inline]
    pub fn get(&self, i: usize) -> Option<&T> { match self.entries.get(i) { Some(Entry::Occupied(t)) => Some(t), _ => None } }
}
#[repr(C)] pub struct Trig { pub terms: Terms, pub rest: [u64; 4] }
#[repr(C)] pub struct Child { pub terms: Terms, pub rest: [u64; 3] }
pub enum Waiting { Trig(Trig), Child(Child) }
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
#[repr(C)] pub struct UserState { pub w0: [u64; 4], pub waiting: L1Map<u64, Waiting>, pub w40: [u64; 3] }
#[repr(C)]
pub struct Bucket { pub hash: u64, pub key: u64, pub value: usize }
#[repr(C)]
pub struct OidMap { pub entries: Vec<Bucket>, pub table: [u64; 4], pub cloids: UserMap }
impl OidMap {
    #[inline(never)]
    pub fn index_of(&self, k: u64) -> Option<usize> { if black_box(k) == 99 { panic!() } black_box((self, k)); black_box(None) }
    #[inline]
    pub fn get(&self, k: u64) -> Option<&usize> { match self.index_of(k) { Some(i) => Some(&self.entries[i].value), None => None } }
}
#[repr(C)]
pub struct Book<M> { pub m: std::marker::PhantomData<M>, pub by_oid: OidMap, pub slab: Slab<BookOrder>, pub sides: [u64; 8], pub users: L1Map<User, UserState>, pub tail: [u64; 3] }

pub const fn same(a: usize, b: usize) { if a != b { panic!("layout") } }
pub const LAY: () = {
    same(size_of::<Waiting>(), 0xd8); same(size_of::<Book<Perp>>(), 0x120); same(size_of::<BookOrder>(), 0x110);
    same(std::mem::offset_of!(Book<Perp>, users), 0xe8); same(std::mem::offset_of!(Book<Perp>, slab), 0x80);
    same(std::mem::offset_of!(BookOrder, terms), 0x20); same(std::mem::offset_of!(BookOrder, user), 0xf8);
    same(size_of::<UserState>(), 0x58); same(size_of::<Terms>(), 0xb8);
    same(std::mem::offset_of!(UserState, waiting), 0x20);
};

#[inline(never)]
pub fn dq_user(d: &VecDeque<(User, UserState)>, k: &User) -> Result<usize, usize> { if black_box(d.len()) == 99 { panic!() } black_box((d, k)); black_box(Ok(0)) }
#[inline(never)]
pub fn dq_wait(d: &VecDeque<(u64, Waiting)>, k: &u64) -> Result<usize, usize> { if black_box(d.len()) == 99 { panic!() } black_box((d, k)); black_box(Ok(0)) }
impl L1Map<User, UserState> {
    #[inline]
    pub fn get(&self, k: &User) -> Option<&UserState> {
        match self { L1Map::Small(d) => match dq_user(d, k) { Ok(i) => d.get(i).map(|e| &e.1), Err(_) => None }, L1Map::Tree(m) => m.get(k) }
    }
}
impl L1Map<u64, Waiting> {
    pub fn get(&self, k: &u64) -> Option<&Waiting> {
        match self { L1Map::Small(d) => match dq_wait(d, k) { Ok(i) => d.get(i).map(|e| &e.1), Err(_) => None }, L1Map::Tree(m) => m.get(k) }
    }
}
impl L1Map<u64, Waiting> {
    #[inline]
    pub fn contains_key(&self, k: &u64) -> bool {
        match self { L1Map::Small(d) => dq_wait(d, k).is_ok(), L1Map::Tree(m) => m.contains_key(k) }
    }
}
impl Waiting {
    #[inline]
    pub fn terms(&self) -> &Terms { match self { Waiting::Trig(t) => &t.terms, Waiting::Child(t) => &t.terms } }
}

/// Book kinds (the by-reference cancel instances are reached from the perp loop 0x5901dd0) and exchange owners.
pub trait Mk { const ID: u64; }
pub struct Perp;
pub struct Spot;
pub struct M;
pub struct L;
impl Mk for (Perp, M) { const ID: u64 = 101; }
impl Mk for (Perp, L) { const ID: u64 = 102; }
impl Mk for (Spot, M) { const ID: u64 = 103; }
impl Mk for (Spot, L) { const ID: u64 = 104; }
pub struct Ev(pub Vec<u64>);
pub struct Ex<M>(PhantomData<M>, pub [u64; 8]);
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum CancelErr { Missing = 0, Other = 1 }
static LOG: LazyLock<String> = LazyLock::new(|| black_box(String::new()));

impl L1Map<User, UserState> {
    #[inline]
    pub fn get_mut(&mut self, k: &User) -> Option<&mut UserState> {
        match self { L1Map::Small(d) => match dq_user(d, k) { Ok(i) => d.get_mut(i).map(|e| &mut e.1), Err(_) => None }, L1Map::Tree(m) => m.get_mut(k) }
    }
}
impl L1Map<u64, Waiting> {
    #[inline]
    pub fn get_mut(&mut self, k: &u64) -> Option<&mut Waiting> {
        match self { L1Map::Small(d) => match dq_wait(d, k) { Ok(i) => d.get_mut(i).map(|e| &mut e.1), Err(_) => None }, L1Map::Tree(m) => m.get_mut(k) }
    }
}
impl Waiting {
    #[inline]
    pub fn terms_mut(&mut self) -> &mut Terms { match self { Waiting::Trig(t) => &mut t.terms, Waiting::Child(t) => &mut t.terms } }
}
impl<T> Slab<T> {
    #[inline]
    pub fn get_mut(&mut self, i: usize) -> Option<&mut T> { match self.entries.get_mut(i) { Some(Entry::Occupied(t)) => Some(t), _ => None } }
}
impl<K> Book<K> {
    #[inline(always)]
    pub fn find(&self, user: User, oid: u64) -> Option<(&Terms, bool)> {
        match self.by_oid.get(oid) {
            Some(&i) => { let o = self.slab.get(i)?; if o.user == user { Some((&o.terms, false)) } else { None } }
            None => { let w = self.users.get(&user)?.waiting.get(&oid)?; Some((w.terms(), true)) }
        }
    }
    #[inline(always)]
    pub fn find_mut(&mut self, user: User, oid: u64) -> Option<&mut Terms> {
        match self.by_oid.get(oid) {
            Some(&i) => { let o = self.slab.get_mut(i)?; if o.user == user { Some(&mut o.terms) } else { None } }
            None => { let w = self.users.get_mut(&user)?.waiting.get_mut(&oid)?; Some(w.terms_mut()) }
        }
    }
    /// Placeholder for 0x58e1400, 0x58e1f40, 0x58e2a80 and 0x58e36c0.
    #[inline(never)]
    pub fn unlink<X>(&mut self, oid: u64, user: &User, ex: &Ex<X>, ev: &mut Ev, why: u8) where (K, X): Mk { if black_box(why) == 99 { panic!() } black_box((self, oid, user, ex, ev, <(K, X)>::ID)); }
}
macro_rules! per_book { ($(#[$a:meta])* $k:ident, $find:ident, $classify:ident, $detach:ident, $unparent:ident, $pair:ident, $orphan:ident) => { impl Book<$k> {
    $(#[$a])*
    #[inline(never)]
    pub fn $find(&self, user: &User, oid: u64) -> Option<(&Terms, bool)> {
        match self.by_oid.get(oid) {
            Some(&i) => { let o = self.slab.get(i)?; if o.user == *user { Some((&o.terms, false)) } else { None } }
            None => { let w = self.users.get(user)?.waiting.get(&oid)?; Some((w.terms(), true)) }
        }
    }
    $(#[$a])*
    #[inline(never)]
    pub fn $classify(&self, user: &User, oid: u64) -> Class {
        let Some((t, _)) = self.find(*user, oid) else { return Class::Missing };
        if self.users.get(user).is_some_and(|s| s.waiting.contains_key(&oid)) || !t.links.children.is_empty() || t.links.parent.is_some() || !matches!(t.links.group, Group::None) { Class::Linked } else { Class::Plain }
    }
    /// Clear the peer link of an order and of its peer.
    $(#[$a])*
    #[inline(never)]
    fn $detach(&mut self, user: User, oid: u64) {
        let Some(t) = self.find_mut(user, oid) else { return };
        if let Group::Peer(p) = std::mem::replace(&mut t.links.group, Group::None) {
            if let Some(t) = self.find_mut(user, p) { t.links.group = Group::None; }
        }
    }
    /// Make two orders the peers of each other.
    $(#[$a])*
    #[inline(never)]
    pub fn $pair(&mut self, user: User, x: u64, y: u64) {
        if let Some(t) = self.find_mut(user, x) { t.links.group = Group::Peer(y); }
        if let Some(t) = self.find_mut(user, y) { t.links.group = Group::Peer(x); }
    }
    /// Clear the parent link of every child order.
    $(#[$a])*
    #[inline(never)]
    pub fn $orphan(&mut self, user: User, oid: u64) {
        let Some(t) = self.find_mut(user, oid) else { return };
        for &c in &t.links.children.to_vec() {
            if let Some(t) = self.find_mut(user, c) { t.links.parent = None; }
        }
    }
    /// Take the parent link of an order and remove the order from the child list of its parent.
    $(#[$a])*
    #[inline(never)]
    pub fn $unparent(&mut self, user: User, oid: u64) {
        let Some(t) = self.find_mut(user, oid) else { return };
        let Some(p) = t.links.parent.take() else { return };
        if let Some(t) = self.find_mut(user, p) { t.links.children.retain(|c| *c != oid); }
    }
} } }
/// How an order may be handled by the cancel path (names inferred).
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Class { Missing = 0, Linked = 1, Plain = 2 }
per_book!(Perp, find_t58ebea0, classify_t58f7a30, detach_t58e6960, unparent_t58e4ec0, pair_t58e4300, orphan_t58e6260);
per_book!(#[target_feature(enable = "sse2")] Spot, find_t58ec190, classify_t58f7f40, detach_t58e6f10, unparent_t58e5510, pair_t58e48e0, orphan_t58e5b60);
macro_rules! cancel { ($k:ident, $x:ident, [$($r:tt)?], [$($v:tt)?], $uty:ty, $cancel:ident, $sib:ident, $detach:ident) => { impl Book<$k> {
    /// Cancel an order after its child orders.
    #[inline(never)]
    pub fn $cancel(&mut self, user: $uty, oid: u64, ex: &Ex<$x>, ev: &mut Ev, why: u8) -> Result<(), CancelErr> {
        let Some((t, _)) = self.find($($v)? user, oid) else { return Err(CancelErr::Missing) };
        for &c in &t.links.children.to_vec() { let _ = self.$cancel(user, c, ex, ev, why); }
        self.unlink(oid, as_ref(user.by_ref()), ex, ev, why);
        Ok(())
    }
    /// Cancel the peer of an order unless the peer id is in the skip set.
    #[inline(never)]
    fn $sib(&mut self, user: User, oid: u64, skip: &BTreeSet<u64>, ex: &Ex<$x>, ev: &mut Ev) {
        if let Some((t, _)) = self.find(user, oid) {
            if let Group::Peer(p) = t.links.group {
                if skip.contains(&p) { let _ = LazyLock::force(&LOG); } else { unsafe { self.$detach(user, p) }; let _ = self.$cancel($($r)? user, p, ex, ev, 0xb); }
            }
        }
    }
} } }
pub trait ByRef { fn by_ref(&self) -> &User; }
impl ByRef for User { #[inline(always)] fn by_ref(&self) -> &User { self } }
impl ByRef for &User { #[inline(always)] fn by_ref(&self) -> &User { self } }
#[inline(always)]
pub fn as_ref(u: &User) -> &User { u }
cancel!(Spot, M, [], [], User, cancel_t58e06e0, sib_t58f6920, detach_t58e6f10);
cancel!(Spot, L, [], [], User, cancel_t58e0b40, sib_t58f64d0, detach_t58e6f10);
cancel!(Perp, M, [&], [*], &User, cancel_t58e0280, sib_t58f6080, detach_t58e6960);
cancel!(Perp, L, [&], [*], &User, cancel_t58e0fa0, sib_t58f5c30, detach_t58e6960);
pub struct A0 { pub user: User, pub oid: u64, pub set: BTreeSet<u64> }
macro_rules! drv { ($n:ident, $k:ident, $x:ident, $c:ident, $s:ident, $f:ident, $y:ident, $u:ident, $p:ident, $o:ident, [$($r:tt)?]) => {
    #[inline(never)]
    pub fn $n(b: &mut Book<$k>, a: &A0, ex: &Ex<$x>, ev: &mut Ev) {
        black_box(b.$c($($r)? a.user, a.oid, ex, ev, 2).is_ok());
        let s = a.set.clone();
        b.$s(a.user, a.oid, &s, ex, ev);
        black_box(unsafe { b.$f(&a.user, a.oid) }.is_some());
        black_box(unsafe { b.$y(&a.user, a.oid) } as u8);
        unsafe { b.$u(a.user, a.oid); b.$p(a.user, a.oid, a.oid ^ 1); b.$o(a.user, a.oid); }
    }
    const _: () = { #[used] static KEEP: fn(&mut Book<$k>, &A0, &Ex<$x>, &mut Ev) = $n; };
} }
drv!(d1, Spot, M, cancel_t58e06e0, sib_t58f6920, find_t58ec190, classify_t58f7f40, unparent_t58e5510, pair_t58e48e0, orphan_t58e5b60, []);
drv!(d2, Spot, L, cancel_t58e0b40, sib_t58f64d0, find_t58ec190, classify_t58f7f40, unparent_t58e5510, pair_t58e48e0, orphan_t58e5b60, []);
drv!(d3, Perp, M, cancel_t58e0280, sib_t58f6080, find_t58ebea0, classify_t58f7a30, unparent_t58e4ec0, pair_t58e4300, orphan_t58e6260, [&]);
drv!(d4, Perp, L, cancel_t58e0fa0, sib_t58f5c30, find_t58ebea0, classify_t58f7a30, unparent_t58e4ec0, pair_t58e4300, orphan_t58e6260, [&]);

pub struct UserMap(pub [u64; 9]);
pub struct CloidMap(pub [u64; 9]);
#[repr(C)] pub struct UserOrders { pub p: [u64; 7], pub by_cloid: CloidMap }
pub mod callee {
    use super::*;
    #[inline(never)]
    pub fn get_user<'a>(m: &'a UserMap, u: &User) -> Option<&'a UserOrders> { if black_box(1) == 2 { panic!("u") } black_box((m, u)); black_box(None) }
    #[inline(never)]
    pub fn get_cloid<'a>(m: &'a CloidMap, c: &Cloid) -> Option<&'a u64> { if black_box(1) == 2 { panic!("c") } black_box((m, c)); black_box(None) }
}
impl UserMap { #[inline] pub fn of(&self, user: User) -> Option<&UserOrders> { callee::get_user(self, &user) } }
impl<K> Book<K> {
    #[inline]
    pub fn by_cloid(&self, user: User, cloid: &Cloid) -> Option<u64> { let o = self.by_oid.cloids.of(user)?; callee::get_cloid(&o.by_cloid, cloid).copied() }
}
#[derive(Clone, Copy)] pub struct Cloid(pub [u8; 16]);
#[derive(Clone, Copy)] pub enum OrderId { Oid(u64), Cloid(Cloid) }
impl OrderId { #[inline] pub fn oid(&self) -> Option<u64> { match self { OrderId::Oid(o) => Some(*o), _ => None } } #[inline] pub fn cloid(&self) -> Option<Cloid> { match self { OrderId::Cloid(c) => Some(*c), _ => None } } #[inline] pub fn is_oid(&self) -> bool { matches!(self, OrderId::Oid(_)) } }
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0, Msg1(String) = 1, List2(Vec<String>) = 2, Dyn3(Box<dyn core::any::Any + Send>) = 3,
    Gone = 0x3b, Bad = 0x3c,
    Nested(Vec<Vec<String>>, Box<[String; 9]>) = 0x3d, Map(BTreeMap<String, Vec<String>>) = 0x9a, Reject { reason: u8, asset: u32 } = 0xc9,
    Pairs(Vec<(String, String)>, Vec<Box<dyn core::any::Any + Send>>) = 0xf1, SpotOff = 0x108,
    Mixed(BTreeMap<u64, String>, Vec<(Vec<u64>, String)>) = 0x160, Last = 0x1a1,
}
#[derive(Clone, Copy, PartialEq, Eq)] #[repr(u8)] pub enum Tif { T0 = 0, T1 = 1, T2 = 2, T3 = 3, T4 = 4 }
#[derive(Clone, Copy, PartialEq, Eq)] #[repr(u8)] pub enum Tpsl { Tp = 0, Sl = 1 }
#[derive(Clone, Copy)] #[repr(C)] pub struct TrigSpec { pub a: u8, pub b: [u8; 8], pub tpsl: Tpsl, pub c: [u8; 6] }
#[derive(Clone, Copy)] pub enum Kind { Limit(Tif), Trigger(TrigSpec) }
#[repr(C)] pub struct NewOrder { pub w0: [u64; 2], pub kind: Kind, pub p20: [u8; 16], pub side: Side, pub reduce_only: bool }
pub const LAY2: () = {
    same(std::mem::offset_of!(NewOrder, side), 0x30); same(std::mem::offset_of!(Book<Perp>, by_oid.cloids), 0x38);
    same(size_of::<Result<Option<(u64, Terms)>, L1Err>>(), 0xc0);
};
macro_rules! modify { ($(#[$a:meta])* $k:ident, $n:ident) => { impl Book<$k> {
    $(#[$a])*
    #[inline(never)]
    pub fn $n(&self, user: &User, id: &OrderId, check: bool, new: &mut NewOrder) -> Result<Option<(u64, Terms)>, L1Err> {
        let oid = match *id { OrderId::Cloid(c) if !id.is_oid() => self.by_cloid(*user, &c), OrderId::Oid(o) => Some(o), _ => None };
        let found = match oid {
            Some(oid) => {
                if let Some(Waiting::Trig(_)) = self.users.get(user).and_then(|s| s.waiting.get(&oid)) { return Err(L1Err::Bad) }
                self.find(*user, oid).map(|(t, w)| (oid, t, w))
            }
            None => None,
        };
        let Some((oid, t, waiting)) = found else { return if check { Ok(None) } else { Err(L1Err::Gone) } };
        if t.reduce_only != new.reduce_only || t.side != new.side { return Err(L1Err::Bad) }
        let lim = matches!(new.kind, Kind::Limit(_));
        if lim & t.links.parent.is_some() { return Err(L1Err::Bad) }
        if !check {
            if waiting { if lim { return Err(L1Err::Bad) } }
            else { match new.kind {
                Kind::Limit(Tif::T0) => {}
                Kind::Limit(Tif::T1) => return Err(L1Err::Bad),
                Kind::Limit(Tif::T2) => new.kind = Kind::Limit(Tif::T0),
                Kind::Limit(Tif::T3) => return Err(L1Err::Bad),
                Kind::Limit(Tif::T4) => return Err(L1Err::Bad),
                Kind::Trigger(_) => return Err(L1Err::Bad),
            } }
        }
        Ok(Some((oid, t.clone())))
    }
} } }
modify!(Perp, modify_t58f9270);
modify!(#[target_feature(enable = "sse2")] Spot, modify_t58f9900);
const _: () = { #[used] static K1: fn(&Book<Perp>, &User, &OrderId, bool, &mut NewOrder) -> Result<Option<(u64, Terms)>, L1Err> = Book::<Perp>::modify_t58f9270; };
#[inline(never)]
pub fn dspot(b: &Book<Spot>, u: &User, id: &OrderId, c: bool, n: &mut NewOrder) -> bool { unsafe { b.modify_t58f9900(u, id, c, n) }.is_ok() }
const _: () = { #[used] static K2: fn(&Book<Spot>, &User, &OrderId, bool, &mut NewOrder) -> bool = dspot; };
pub static KEEP: u64 = 1;
/// Device: weight for the alloc::raw_vec codegen unit, see README.
pub mod w {
    pub struct Wt<const N: usize>(pub [u64; N]);
    pub fn p<const N: usize>(v: &mut Vec<Wt<N>>, x: Wt<N>) { v.push(x) }
    macro_rules! weight { ($($n:literal)*) => { #[used] pub static WEIGHT: &[usize] = &[]; $( const _: () = { #[used] static S: fn(&mut Vec<Wt<$n>>, Wt<$n>) = p::<$n>; }; )* } }
    weight!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 295 296 297 298 299 300 301 302 303 304 305 306 307 308 309 310 311 312 313 314 315 316 317 318 319 320 321 322 323 324 325 326 327 328 329 330 331 332 333 334 335 336 337 338 339 340 341 342 343 344 345 346 347 348 349 350 351 352 353 354 355 356 357 358 359 360 361 362 363 364 365 366 367 368 369 370 371 372 373 374 375 376 377 378 379 380 381 382 383 384 385 386 387 388 389 390 391 392 393 394 395 396 397 398 399 400 401 402 403 404 405 406 407 408 409 410 411 412 413 414 415 416 417 418 419 420 421 422 423 424 425 426 427 428 429 430 431 432 433 434 435 436 437 438 439 440 441 442 443 444 445 446 447 448 449 450 451 452 453 454 455 456 457 458 459 460 461 462 463 464 465 466 467 468 469 470 471 472 473 474 475 476 477 478 479 480 481 482 483 484 485 486 487 488 489 490 491 492 493 494 495 496 497 498 499);
}

impl Clone for Terms {
    #[inline(never)]
    fn clone(&self) -> Terms { Terms { w00: self.w00, links: self.links.clone(), w48: self.w48, linked: self.linked.clone(), limit_px: self.limit_px, b98: self.b98, reduce_only: self.reduce_only, cloid: self.cloid, side: self.side } }
}
macro_rules! link { ($(#[$a:meta])* $k:ident, $find:ident, $pair:ident, $adopt:ident, $link:ident) => { impl Book<$k> {
    /// Add children to a parent order (skipping ids already present) and point every child at the parent.
    $(#[$a])*
    #[inline(never)]
    pub fn $adopt(&mut self, user: User, parent: u64, children: Vec<u64>) {
        if let Some(t) = self.find_mut(user, parent) {
            for &c in &children { if !t.links.children.iter().any(|x| *x == c) { t.links.children.push(c); } }
        }
        for c in children { if let Some(t) = self.find_mut(user, c) { t.links.parent = Some(parent); } }
    }
    /// Restore the links of an order from its terms: keep live children, rejoin the parent, re-pair the peer.
    $(#[$a])*
    #[inline(never)]
    pub fn $link(&mut self, user: User, oid: u64, terms: Terms) {
        let Links { parent, group, mut children } = terms.links;
        children.retain(|&c| unsafe { self.$find(&{ user }, c) }.is_some());
        if let Some(p) = parent { unsafe { self.$adopt(user, p, vec![oid]) }; }
        if let Group::Peer(peer) = group { if self.find(user, peer).is_some() { unsafe { self.$pair(user, oid, peer) }; } }
        unsafe { self.$adopt(user, oid, children) };
    }
} } }
link!(Perp, find_t58ebea0, pair_t58e4300, adopt_t58ee320, link_t58f8d30);
link!(#[target_feature(enable = "sse2")] Spot, find_t58ec190, pair_t58e48e0, adopt_t58edb20, link_t58f87f0);
const _: () = { #[used] static LK1: unsafe fn(&mut Book<Perp>, User, u64, Terms) = Book::<Perp>::link_t58f8d30; #[used] static LK2: unsafe fn(&mut Book<Spot>, User, u64, Terms) = Book::<Spot>::link_t58f87f0; };
