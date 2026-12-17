//! Model of node #115 `consensus/node_ips.rs`. MIT. Names are descriptive.
use rules::*;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::panic::Location;
use map::L1Map;

/// Sized jemalloc entry points under their prefixed names. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        match align_flags(&Layout::from_size_align_unchecked(size, layout.align())) {
            0 => _rjem_realloc(ptr, size),
            flags => _rjem_rallocx(ptr, size, flags),
        }
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

pub mod limited {
    use std::fmt::{self, Debug, Display, Formatter, Write};

    pub struct Limited<T>(pub T);
    struct Writer<'a, 'b> {
        out: &'a mut Formatter<'b>,
        left: usize,
    }
    impl Write for Writer<'_, '_> {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            if self.left == 0 {
                return Ok(());
            }
            let mut end = self.left.min(text.len());
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            self.left = if end < text.len() { 0 } else { self.left - end };
            self.out.write_str(&text[..end])
        }
    }
    impl<T: Debug> Debug for Limited<T> {
        fn fmt(&self, f: &mut Formatter) -> fmt::Result {
            let mut writer = Writer { out: f, left: 10_000 };
            write!(writer, "{:?}", self.0)?;
            if writer.left == 0 { writer.out.write_str("[...]") } else { Ok(()) }
        }
    }
    impl<T: Display> Display for Limited<T> {
        fn fmt(&self, f: &mut Formatter) -> fmt::Result {
            let mut writer = Writer { out: f, left: 10_000 };
            write!(writer, "{}", self.0)?;
            if writer.left == 0 { writer.out.write_str("[...]") } else { Ok(()) }
        }
    }
}

pub mod map {
    use super::*;

    /// A map kept as a sorted ring while it is small, 32 bytes.
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub enum IntoIter<K, V> {
        Large(btree_map::IntoIter<K, V>),
        Small(vec_deque::IntoIter<(K, V)>),
    }
    impl<K, V> Iterator for IntoIter<K, V> {
        type Item = (K, V);
        #[inline]
        fn next(&mut self) -> Option<(K, V)> {
            match self {
                IntoIter::Small(entries) => entries.next(),
                IntoIter::Large(entries) => entries.next(),
            }
        }
    }
    impl<K, V> IntoIterator for L1Map<K, V> {
        type Item = (K, V);
        type IntoIter = IntoIter<K, V>;
        #[inline]
        fn into_iter(self) -> IntoIter<K, V> {
            match self {
                L1Map::Small(entries) => IntoIter::Small(entries.into_iter()),
                L1Map::Large(entries) => IntoIter::Large(entries.into_iter()),
            }
        }
    }
    impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
        #[inline]
        fn from_iter<I: IntoIterator<Item = (K, V)>>(entries: I) -> Self {
            assemble(entries.into_iter().collect())
        }
    }

    /// Sorted by key, the last of equal keys kept, a ring up to 64 entries.
    #[inline(never)]
    fn build<K: Ord, V>(mut entries: Vec<(K, V)>) -> L1Map<K, V> {
        order(&mut entries);
        entries.dedup_by(|later, kept| {
            let same = later.0 == kept.0;
            if same {
                std::mem::swap(later, kept);
            }
            same
        });
        sorted(entries)
    }
    fn sorted<K: Ord, V>(entries: Vec<(K, V)>) -> L1Map<K, V> {
        if entries.len() > 64 {
            L1Map::Large(entries.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(entries);
            ring.shrink_to_fit();
            L1Map::Small(ring)
        }
    }
    /// The exported entry to `build`, which stays private to this unit.
    #[cold]
    pub fn assemble<K: Ord, V>(entries: Vec<(K, V)>) -> L1Map<K, V> {
        build(entries)
    }
}

/// The host firewall's table of blocked addresses, behind a named lock.
pub mod firewall {
    use super::*;

    pub struct Lock([u8; 0x28]);
    pub struct Table(u64);
    pub struct Firewall {
        before: [u8; 0x130],
        lock: Lock,
        table: Table,
    }
    /// Names a lock scope in the trace.
    pub enum Name {
        Static(&'static str),
        Numbered(u64, u64),
    }
    /// Stand-in for the traced lock scope, which also runs the decision below.
    #[inline(never)]
    fn scope<R, F: FnOnce() -> R>(lock: &Lock, run: F, depth: u32, at: &'static Location<'static>) -> R {
        black_box((lock, depth, at));
        run()
    }
    /// Stand-in for the table lookup.
    #[inline(never)]
    fn query(firewall: &Firewall, ip: &Ipv4Addr) -> u8 {
        black_box((firewall, ip));
        black_box(1)
    }
    /// Stand-in for the lookup of the table's file name.
    #[inline(never)]
    fn describe(firewall: &Firewall, name: &Name) -> String {
        black_box((firewall, name));
        assert!(black_box(true));
        String::new()
    }
    impl Firewall {
        #[inline]
        #[track_caller]
        pub fn is_blocked<F: FnOnce(u8) -> bool>(&self, ip: Ipv4Addr, decide: F) -> bool {
            let name = Name::Static("firewall_filtered_check_is_blocked");
            let at = Location::caller();
            scope(
                &self.lock,
                || {
                    let raw = query(self, &ip);
                    let blocked = decide(raw);
                    black_box(&name);
                    blocked
                },
                0,
                at,
            )
        }
        #[inline]
        #[track_caller]
        pub fn file_name(&self) -> String {
            let name = Name::Static("firewall_filtered_get_fln");
            let at = Location::caller();
            scope(&self.lock, || describe(self, &name), 0, at)
        }
    }
}

/// Which entries of the map the firewall lets through.
pub mod trust {
    use super::firewall::Firewall;
    use super::*;

    /// Result 2 means the table has no answer. The entry is recorded, and kept unless `strict`.
    /// This decision runs inside the lock scope, so these functions do not show it.
    #[inline]
    pub fn trusted<'a>(firewall: &'a Firewall, missing: &'a mut Vec<(Address, Ipv4Addr)>, strict: &'a bool) -> impl FnMut(&(Address, Ipv4Addr)) -> bool + 'a {
        move |&(address, ip)| {
            !firewall.is_blocked(ip, |raw| match raw {
                2 => {
                    missing.push((address, ip));
                    *strict
                }
                other => other != 0,
            })
        }
    }

    /// Another user of the filter's steps.
    #[inline(never)]
    pub fn walk(entries: super::map::IntoIter<Address, Ipv4Addr>, each: fn(&(Address, Ipv4Addr)) -> bool) -> Vec<(Address, Ipv4Addr)> {
        let mut kept = Vec::with_capacity(4);
        let mut entries = entries.filter(each);
        while let Some(entry) = entries.next() {
            kept.push(entry);
        }
        kept
    }
}

/// The addresses a node trusts its peers at.
pub mod node_ips {
    use super::firewall::Firewall;
    use super::limited::Limited;
    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Chain { A, B, C, D }
    /// 104 bytes. The three trees after the map are only moved and dropped here.
    #[repr(C)]
    pub struct NodeIps {
        pub ips: L1Map<Address, Ipv4Addr>,
        pub first: BTreeSet<Address>,
        pub second: BTreeSet<Address>,
        pub third: BTreeMap<u64, Vec<u8>>,
    }
    impl NodeIps {
        /// Drops the addresses the firewall rejects. The missing ones are logged once per call.
        #[inline(never)]
        pub fn filtered(mut self, chain: Chain, firewall: &Firewall, report: bool) -> NodeIps {
            let strict = chain == Chain::D;
            let mut missing = vec![];
            self.ips = self
                .ips
                .into_iter()
                .filter(super::trust::trusted(firewall, &mut missing, &strict))
                .collect();
            if report && strict && !missing.is_empty() {
                log(
                    Level::default(),
                    format_args!(
                        "{}",
                        Limited(format_args!(
                            "Node IPs missing in {}, defaulting to untrusted: {:#?}. Update this file ASAP to avoid excessive timeouts and potential jailing.",
                            firewall.file_name(),
                            missing
                        ))
                    ),
                    Location::caller(),
                );
            }
            self
        }
    }
}

/// Other users of library functions, so that they stay out of line.
pub mod users {
    use super::*;
    /// Another user of the firewall's check, so that its lock scope keeps every argument.
    #[inline(never)]
    pub fn admits(firewall: &firewall::Firewall, missing: &mut Vec<(Address, Ipv4Addr)>, strict: &bool, entry: &(Address, Ipv4Addr)) -> bool {
        trust::trusted(firewall, missing, strict)(entry)
    }
    #[inline(never)]
    pub fn tree(entries: Vec<(Address, Ipv4Addr)>) -> BTreeMap<Address, Ipv4Addr> {
        entries.into_iter().collect()
    }
    #[inline(never)]
    pub fn shrink(ring: &mut VecDeque<(Address, Ipv4Addr)>) {
        ring.shrink_to_fit()
    }
    #[inline(never)]
    pub fn discard<T>(value: T, values: &mut Vec<T>) {
        values.clear();
        drop(value)
    }
    #[inline(never)]
    pub fn read(map: BTreeMap<Address, Ipv4Addr>, each: fn(Address, Ipv4Addr)) {
        for (k, v) in map {
            each(k, v)
        }
    }
    #[inline(never)]
    pub fn debug(v: &Vec<(Address, Ipv4Addr)>, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        std::fmt::Debug::fmt(v, f)
    }
}

fn main() {
    black_box(node_ips::NodeIps::filtered as fn(_, _, _, _) -> _);
    black_box(trust::walk as fn(_, _) -> _);
    black_box(users::admits as fn(_, _, _, _) -> _);
    black_box(users::tree as fn(_) -> _);
    black_box(users::shrink as fn(_));
    black_box(users::read as fn(_, _));
    black_box(users::debug as fn(_, _) -> _);
    black_box(users::discard::<map::IntoIter<Address, Ipv4Addr>> as fn(_, _));
    black_box(users::discard::<L1Map<Address, Ipv4Addr>> as fn(_, _));
    black_box(users::discard::<BTreeSet<Address>> as fn(_, _));
    black_box(users::discard::<BTreeMap<u64, Vec<u8>>> as fn(_, _));
}
