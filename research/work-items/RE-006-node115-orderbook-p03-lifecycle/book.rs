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
pub struct Linked { pub w18: u64, pub user: User, pub legs: Vec<[u64; 4]> }
/// Tagged word pair at terms +0x20: code tests tag == 1 as a full word, so there are at least three variants. Names are inferred.
pub enum Group { None, Peer(u64), Other(u64) }
#[repr(C)] pub struct Links { pub w10: Option<u64>, pub group: Group, pub children: Vec<u64> }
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
pub struct OidMap { pub entries: Vec<Bucket>, pub table: [u64; 4], pub pad: [u64; 9] }
impl OidMap {
    #[inline(never)]
    pub fn index_of(&self, k: u64) -> Option<usize> { black_box((self, k)); black_box(None) }
    #[inline]
    pub fn get(&self, k: u64) -> Option<&usize> { match self.index_of(k) { Some(i) => Some(&self.entries[i].value), None => None } }
}
#[repr(C)]
pub struct Book<M> { pub m: std::marker::PhantomData<M>, pub by_oid: OidMap, pub slab: Slab<BookOrder>, pub sides: [u64; 8], pub users: L1Map<User, UserState>, pub tail: [u64; 3] }

pub const fn same(a: usize, b: usize) { if a != b { panic!("layout") } }
pub const LAY: () = {
    same(size_of::<Waiting>(), 0xd8); same(size_of::<Book<Px>>(), 0x120); same(size_of::<BookOrder>(), 0x110);
    same(std::mem::offset_of!(Book<Px>, users), 0xe8); same(std::mem::offset_of!(Book<Px>, slab), 0x80);
    same(std::mem::offset_of!(BookOrder, terms), 0x20); same(std::mem::offset_of!(BookOrder, user), 0xf8);
    same(size_of::<UserState>(), 0x58); same(size_of::<Terms>(), 0xb8);
    same(std::mem::offset_of!(UserState, waiting), 0x20);
};

#[inline(never)]
pub fn dq_user(d: &VecDeque<(User, UserState)>, k: &User) -> Result<usize, usize> { black_box((d, k)); black_box(Ok(0)) }
#[inline(never)]
pub fn dq_wait(d: &VecDeque<(u64, Waiting)>, k: &u64) -> Result<usize, usize> { black_box((d, k)); black_box(Ok(0)) }
impl L1Map<User, UserState> {
    #[inline]
    pub fn get(&self, k: &User) -> Option<&UserState> {
        match self { L1Map::Small(d) => match dq_user(d, k) { Ok(i) => d.get(i).map(|e| &e.1), Err(_) => None }, L1Map::Tree(m) => m.get(k) }
    }
}
impl L1Map<u64, Waiting> {
    #[inline]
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

pub trait Mk { const ID: u64; }
pub struct Pm; pub struct Pl; pub struct Sm; pub struct Sl;
impl Mk for Pm { const ID: u64 = 101; }
impl Mk for Pl { const ID: u64 = 102; }
impl Mk for Sm { const ID: u64 = 103; }
impl Mk for Sl { const ID: u64 = 104; }
pub type Px = Pm;
pub struct Ev(pub Vec<u64>);
pub struct Ex<M>(PhantomData<M>, pub [u64; 8]);
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum CancelErr { Missing = 0, Other = 1 }
static LOG: LazyLock<String> = LazyLock::new(|| black_box(String::new()));

impl<M: Mk> Book<M> {
    #[inline(always)]
    pub fn find(&self, user: User, oid: u64) -> Option<(&Terms, bool)> {
        match self.by_oid.get(oid) {
            Some(&i) => { let o = self.slab.get(i)?; if o.user == user { Some((&o.terms, false)) } else { None } }
            None => { let w = self.users.get(&user)?.waiting.get(&oid)?; Some((w.terms(), true)) }
        }
    }
    #[inline(never)]
    pub fn find_ref(&self, user: &User, oid: u64) -> Option<(&Terms, bool)> {
        match self.by_oid.get(oid) {
            Some(&i) => { let o = self.slab.get(i)?; if o.user == *user { Some((&o.terms, false)) } else { None } }
            None => { let w = self.users.get(user)?.waiting.get(&oid)?; Some((w.terms(), true)) }
        }
    }
    #[inline(never)]
    pub fn unlink(&mut self, oid: u64, user: &User, ex: &Ex<M>, ev: &mut Ev, why: u8) { if black_box(why) == 99 { panic!() } black_box((self, oid, user, ex, ev, M::ID)); }
    #[inline(never)]
    pub fn detach(&mut self, mut user: User, oid: u64) { black_box(&mut user); if black_box(oid) == 99 { panic!() } black_box((self, M::ID)); }
}
macro_rules! book { ($(#[$a:meta])* $m:ident, $find:ident) => { impl Book<$m> {
    $(#[$a])*
    #[inline(never)]
    pub fn $find(&self, user: &User, oid: u64) -> Option<(&Terms, bool)> {
        match self.by_oid.get(oid) {
            Some(&i) => { let o = self.slab.get(i)?; if o.user == *user { Some((&o.terms, false)) } else { None } }
            None => { let w = self.users.get(user)?.waiting.get(&oid)?; Some((w.terms(), true)) }
        }
    }
} } }
book!(Pm, find_t58ebea0);
book!(#[target_feature(enable = "sse2")] Pl, find_t58ec190);
/// How an order may be handled by the cancel path (names inferred).
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Class { Missing = 0, Linked = 1, Plain = 2 }
macro_rules! classify { ($(#[$a:meta])* $m:ident, $n:ident) => { impl Book<$m> {
    $(#[$a])*
    #[inline(never)]
    pub fn $n(&self, user: &User, oid: u64) -> Class {
        let Some((t, _)) = self.find(*user, oid) else { return Class::Missing };
        if self.users.get(user).is_some_and(|s| s.waiting.contains_key(&oid)) || !t.links.children.is_empty() || t.links.w10.is_some() || !matches!(t.links.group, Group::None) { Class::Linked } else { Class::Plain }
    }
} } }
classify!(Pm, classify_t58f7a30);
classify!(#[target_feature(enable = "sse2")] Pl, classify_t58f7f40);

macro_rules! cancel_copy { ($m:ident, $cancel:ident, $sib:ident) => { impl Book<$m> {
    #[inline(never)]
    pub fn $cancel(&mut self, user: User, oid: u64, ex: &Ex<$m>, ev: &mut Ev, why: u8) -> Result<(), CancelErr> {
        let Some((t, _)) = self.find(user, oid) else { return Err(CancelErr::Missing) };
        for &c in &t.links.children.to_vec() { let _ = self.$cancel(user, c, ex, ev, why); }
        self.unlink(oid, &user, ex, ev, why);
        Ok(())
    }
    #[inline(never)]
    fn $sib(&mut self, user: User, oid: u64, skip: &BTreeSet<u64>, ex: &Ex<$m>, ev: &mut Ev) {
        if let Some((t, _)) = self.find(user, oid) {
            if let Group::Peer(p) = t.links.group {
                if skip.contains(&p) { let _ = LazyLock::force(&LOG); } else { self.detach(user, p); let _ = self.$cancel(user, p, ex, ev, 0xb); }
            }
        }
    }
} } }
macro_rules! cancel_ref { ($m:ident, $cancel:ident, $sib:ident) => { impl Book<$m> {
    #[inline(never)]
    pub fn $cancel(&mut self, user: &User, oid: u64, ex: &Ex<$m>, ev: &mut Ev, why: u8) -> Result<(), CancelErr> {
        let Some((t, _)) = self.find(*user, oid) else { return Err(CancelErr::Missing) };
        for &c in &t.links.children.to_vec() { let _ = self.$cancel(user, c, ex, ev, why); }
        self.unlink(oid, user, ex, ev, why);
        Ok(())
    }
    #[inline(never)]
    fn $sib(&mut self, user: User, oid: u64, skip: &BTreeSet<u64>, ex: &Ex<$m>, ev: &mut Ev) {
        if let Some((t, _)) = self.find(user, oid) {
            if let Group::Peer(p) = t.links.group {
                if skip.contains(&p) { let _ = LazyLock::force(&LOG); } else { self.detach(user, p); let _ = self.$cancel(&user, p, ex, ev, 0xb); }
            }
        }
    }
} } }
cancel_copy!(Sm, cancel_t58e06e0, sib_t58f6920);
cancel_copy!(Sl, cancel_t58e0b40, sib_t58f64d0);
cancel_ref!(Pm, cancel_t58e0280, sib_t58f6080);
cancel_ref!(Pl, cancel_t58e0fa0, sib_t58f5c30);
pub struct A0 { pub user: User, pub oid: u64, pub set: BTreeSet<u64> }
macro_rules! drv { ($n:ident, $m:ident, $c:ident, $s:ident, $($r:tt)?) => {
    #[inline(never)]
    pub fn $n(b: &mut Book<$m>, a: &A0, ex: &Ex<$m>, ev: &mut Ev) { black_box(b.$c($($r)? a.user, a.oid, ex, ev, 2).is_ok()); let s = a.set.clone(); b.$s(a.user, a.oid, &s, ex, ev); black_box(1); }
} }
drv!(d1, Sm, cancel_t58e06e0, sib_t58f6920, );
drv!(d2, Sl, cancel_t58e0b40, sib_t58f64d0, );
drv!(d3, Pm, cancel_t58e0280, sib_t58f6080, &);
drv!(d4, Pl, cancel_t58e0fa0, sib_t58f5c30, &);
#[inline(never)]
pub fn d5(b: &Book<Pm>, u: &User, o: u64) -> bool { black_box(b.classify_t58f7a30(u, o) as u8);black_box(b.find_t58ebea0(u, o)).is_some() }
#[used]
pub static KEEP: (fn(&mut Book<Sm>, &A0, &Ex<Sm>, &mut Ev), fn(&mut Book<Sl>, &A0, &Ex<Sl>, &mut Ev), fn(&mut Book<Pm>, &A0, &Ex<Pm>, &mut Ev), fn(&mut Book<Pl>, &A0, &Ex<Pl>, &mut Ev), fn(&Book<Pm>, &User, u64) -> bool) = (d1, d2, d3, d4, d5);

/// Device: weight for the alloc::raw_vec codegen unit, so that at two units rustc merges the BTreeMap search units into the
/// book unit and keeps RawVecInner::try_allocate_in apart.
#[inline(never)]
pub fn d6(b: &Book<Pl>, u: &User, o: u64) -> bool { unsafe { black_box(b.classify_t58f7f40(u, o) as u8); black_box(b.find_t58ec190(u, o)).is_some() } }
#[used]
pub static KEEP2: fn(&Book<Pl>, &User, u64) -> bool = d6;
pub mod w {
    pub struct Wt<const N: usize>(pub [u64; N]);
    pub fn p<const N: usize>(v: &mut Vec<Wt<N>>, x: Wt<N>) { v.push(x) }
    macro_rules! weight { ($($n:literal)*) => { #[used] pub static WEIGHT: &[usize] = &[]; $( const _: () = { #[used] static S: fn(&mut Vec<Wt<$n>>, Wt<$n>) = p::<$n>; }; )* } }
    weight!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199);
}
