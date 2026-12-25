//! RE-012 probe (MIT): Vec::from_iter of the computed-IP filter in node 115 0x5b95f50 (420 B), called once from
//! 0x5b2aa70. Built on the SmallMapIter and the BTreeSet<[u8; 20]> member filter of RE-010-i3919-member-find-map
//! (stand-in K24/V88 types: only sizes and offsets are observed; the IP is at value +0x38, the user at +0x3c) and the
//! LazyLock pair table of RE-012-i3919-node-runtime-private-ip-table. Build devices, not claims about the node:
//! Fm is std's FilterMap with find_map behind a never-inlined wrapper (in #115 the find_map 0x543f480 is out of
//! line), translate is marked inline. Map::next (the callee 0x5ab7c60) matches when the private test is a pattern
//! match with a 16..=31 range and the two directions are separate inline helpers (to_priv / to_pub); see README.
use std::collections::{btree_map, vec_deque, BTreeSet};
use std::hint::black_box;

pub type Address = [u8; 20];

#[repr(C)]
pub struct K24 {
    pub a: [u64; 3],
}

#[repr(C)]
pub struct V88 {
    pub pad0: [u64; 7],
    pub ip: std::net::Ipv4Addr,
    pub user: Address,
    pub pad2: u64,
}

pub enum SmallMapIter<'a, K, V> {
    BTree(btree_map::Iter<'a, K, V>),
    VecDeque(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> SmallMapIter<'a, K, V> {
    #[inline(never)]
    fn next_slow(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            SmallMapIter::BTree(it) => it.next(),
            _ => None,
        }
    }
}

impl<'a, K, V> Iterator for SmallMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            SmallMapIter::VecDeque(it) => it.next().map(|(k, v)| (k, v)),
            _ => self.next_slow(),
        }
    }
}

fn force_find_map<'f, I: Iterator, B, F: FnMut(I::Item) -> Option<B>>(it: &mut I, f: &'f mut F) -> Option<B> {
    let fptr: fn(&mut I, &'f mut F) -> Option<B> = Iterator::find_map;
    black_box(fptr)(it, f)
}

#[inline(never)]
pub fn find_member<'a>(it: &mut SmallMapIter<'a, K24, V88>, set: &'a BTreeSet<Address>) -> Option<&'a V88> {
    let mut f = move |(_, v): (&'a K24, &'a V88)| if set.contains(&v.user) { Some(v) } else { None };
    force_find_map(it, &mut f)
}

#[unsafe(no_mangle)]
pub extern "C" fn probe_find_member() -> usize {
    black_box(find_member as fn(_, _) -> _) as usize
}

pub struct Fm<I, F> { iter: I, f: F }
#[inline(never)]
fn fm<I: Iterator, B, F: FnMut(I::Item) -> Option<B>>(it: &mut I, f: &mut F) -> Option<B> { it.find_map(f) }
impl<B, I: Iterator, F: FnMut(I::Item) -> Option<B>> Iterator for Fm<I, F> {
    type Item = B;
    #[inline]
    fn next(&mut self) -> Option<B> { fm(&mut self.iter, &mut self.f) }
}
pub mod ipset {
    use super::*;

use std::sync::LazyLock;
pub static PRIVATE_TO_PUBLIC: LazyLock<Vec<(Ipv4Addr, Ipv4Addr)>> = LazyLock::new(|| {
    vec![
        (Ipv4Addr::new(172, 31, 8, 148), Ipv4Addr::new(43, 206, 47, 239)),
        (Ipv4Addr::new(172, 31, 8, 11), Ipv4Addr::new(3, 115, 82, 128)),
        (Ipv4Addr::new(172, 31, 0, 143), Ipv4Addr::new(54, 250, 198, 159)),
        (Ipv4Addr::new(172, 31, 5, 30), Ipv4Addr::new(54, 64, 115, 135)),
        (Ipv4Addr::new(172, 31, 3, 250), Ipv4Addr::new(18, 177, 47, 248)),
        (Ipv4Addr::new(172, 31, 1, 142), Ipv4Addr::new(18, 182, 46, 12)),
        (Ipv4Addr::new(172, 31, 14, 167), Ipv4Addr::new(43, 206, 157, 116)),
        (Ipv4Addr::new(172, 31, 12, 35), Ipv4Addr::new(43, 207, 136, 220)),
    ]
});

#[inline]
fn privv(ip: Ipv4Addr) -> bool { matches!(ip.octets(), [10, ..] | [192, 168, ..] | [172, 16..=31, ..]) }
#[inline]
fn to_priv(ip: Ipv4Addr) -> Option<Ipv4Addr> { if privv(ip) { None } else { PRIVATE_TO_PUBLIC.iter().find_map(|&(a, b)| (ip == b).then_some(a)) } }
#[inline]
fn to_pub(ip: Ipv4Addr) -> Option<Ipv4Addr> { if !privv(ip) { None } else { PRIVATE_TO_PUBLIC.iter().find_map(|&(a, b)| (ip == a).then_some(b)) } }
#[inline]
pub fn translate(ip: Ipv4Addr, local_main: bool) -> Ipv4Addr {
    if local_main { to_priv(ip) } else { to_pub(ip) }.unwrap_or(ip)
}
pub fn mk<'a>(it: SmallMapIter<'a, K24, V88>, set: &'a BTreeSet<Address>, local_main: &'a bool) -> impl Iterator<Item = (Address, Ipv4Addr)> + 'a {
    Fm { iter: it, f: move |(_, v): (&'a K24, &'a V88)| if set.contains(&v.user) { Some(v) } else { None } }
        .map(move |v| (v.user, translate(v.ip, *local_main)))
}

#[inline(never)]
pub fn computed<'a>(it: SmallMapIter<'a, K24, V88>, set: &'a BTreeSet<Address>, local_main: &'a bool) -> Vec<(Address, Ipv4Addr)> {
    mk(it, set, local_main).collect()
}

fn force_next<I: Iterator>(it: &mut I) -> Option<I::Item> {
    let f: fn(&mut I) -> Option<I::Item> = Iterator::next;
    black_box(f)(it)
}

#[inline(never)]
pub fn first<'a>(it: SmallMapIter<'a, K24, V88>, set: &'a BTreeSet<Address>, local_main: &'a bool) -> Option<(Address, Ipv4Addr)> {
    let mut i = mk(it, set, local_main);
    force_next(&mut i)
}

}
use std::net::Ipv4Addr;
use ipset::*;
#[unsafe(no_mangle)]
pub extern "C" fn probe_computed() -> usize {
    black_box(computed as fn(_, _, _) -> _) as usize
}
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[global_allocator]
static A: Je = Je;

