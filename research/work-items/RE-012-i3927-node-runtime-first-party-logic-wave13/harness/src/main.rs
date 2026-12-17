#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use std::mem::ManuallyDrop;
use parking_lot::{RwLock, RwLockReadGuard};
use rand::Rng;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::ptr::drop_in_place;
use std::sync::Arc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// 1. 0x5431a50 (181B): <BTreeSet<Ipv4Addr> as Debug>::fmt
#[inline(never)]
pub fn debug_btreeset_ipv4(s: &BTreeSet<Ipv4Addr>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(s, f)
}
#[inline(never)]
pub fn keep_debug_set_entries(s: &BTreeSet<Ipv4Addr>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_set().entries(s.iter()).finish()
}

#[repr(C)]
pub struct VecHead176 {
    pub v: ManuallyDrop<Vec<u8>>,
    pub pad: [u64; 19],
}
impl Drop for VecHead176 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable");
        }
        black_box(self);
    }
}

// 2. 0x2c83070 & 0x5a3b6a0 (2x 188B = 376B): drop_in_place::<Option<Inner188>>
#[repr(C)]
pub struct Item88 {
    pub pad0: [u64; 3],
    pub v: Vec<u8>,
    pub pad1: [u64; 5],
}
pub enum Multi188 {
    Data(Vec<Item88>),
    Empty1,
    Empty2,
}
pub struct Inner188 {
    pub head: VecHead176,
    pub tail: Multi188,
}

// 3. 0x5646000 (79B): conditional RwLock::read
#[repr(C)]
pub struct CondLock79 {
    pub disabled: bool,
    pub lock: RwLock<u64>,
}
pub enum CondGuard79<'a> {
    Locked(RwLockReadGuard<'a, u64>),
    Unlocked(&'a RwLock<u64>),
}
#[inline(never)]
pub fn cond_read_79(s: &CondLock79) -> CondGuard79<'_> {
    if s.disabled {
        CondGuard79::Unlocked(&s.lock)
    } else {
        CondGuard79::Locked(s.lock.read())
    }
}

// 4. 0x4fac6a0 (108B): Arc<RwLock<Inner108>>::read().count
#[repr(C)]
pub struct Inner108 {
    pub pad: [u64; 3],
    pub count: u64,
}
#[inline(never)]
pub fn read_count_108(arc: &Arc<RwLock<Inner108>>) -> u64 {
    arc.read().count
}

// 5/6/7. L1Map<Ipv4Addr, (usize, u64)> connections.rs:
//   - 0x4fac710 (203B): acquire_permit_203
//   - 0x4fb52e0 (341B): <Permit341 as Drop>::drop
//   - 0x4fac7e0 (362B): contains_ip_362
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum L1Entry<'a, K, V> {
    Vacant(L1Vacant<'a, K, V>),
    Occupied(L1Occupied<'a, K, V>),
}
pub enum L1Occupied<'a, K, V> {
    Small { vec: &'a mut VecDeque<(K, V)>, idx: usize },
    Large(std::collections::btree_map::OccupiedEntry<'a, K, V>),
}
pub enum L1Vacant<'a, K, V> {
    Small(&'a mut VecDeque<(K, V)>, K),
    Large(std::collections::btree_map::VacantEntry<'a, K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    pub fn entry(&mut self, k: K) -> L1Entry<'_, K, V> {
        if black_box(false) {
            panic!("unreachable");
        }
        match self {
            L1Map::Small(v) => {
                if let Some(idx) = v.iter().position(|(ek, _)| ek == &k) {
                    L1Entry::Occupied(L1Occupied::Small { vec: v, idx })
                } else {
                    L1Entry::Vacant(L1Vacant::Small(v, k))
                }
            }
            L1Map::Large(m) => match m.entry(k) {
                std::collections::btree_map::Entry::Occupied(e) => {
                    L1Entry::Occupied(L1Occupied::Large(e))
                }
                std::collections::btree_map::Entry::Vacant(e) => {
                    L1Entry::Vacant(L1Vacant::Large(e))
                }
            },
        }
    }
    #[inline(never)]
    fn small_binary_search(v: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        if black_box(false) {
            panic!("unreachable");
        }
        v.binary_search_by_key(&k, |(ek, _)| ek)
    }
    pub fn contains_key(&self, k: &K) -> bool {
        match self {
            L1Map::Small(v) => Self::small_binary_search(v, k).is_ok(),
            L1Map::Large(m) => m.contains_key(k),
        }
    }
}
impl<'a, K: Ord, V: Default> L1Entry<'a, K, V> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V {
        if black_box(false) {
            panic!("unreachable");
        }
        match self {
            L1Entry::Occupied(o) => match o {
                L1Occupied::Small { vec, idx } => &mut vec[idx].1,
                L1Occupied::Large(e) => e.into_mut(),
            },
            L1Entry::Vacant(v) => match v {
                L1Vacant::Small(vec, k) => {
                    vec.push_back((k, V::default()));
                    &mut vec.back_mut().unwrap().1
                }
                L1Vacant::Large(e) => e.insert(V::default()),
            },
        }
    }
}
impl<'a, K: Ord, V> L1Occupied<'a, K, V> {
    pub fn get_mut(&mut self) -> &mut V {
        match self {
            L1Occupied::Small { vec, idx } => &mut vec[*idx].1,
            L1Occupied::Large(e) => e.get_mut(),
        }
    }
    #[inline(never)]
    pub fn remove_entry(self) -> (K, V) {
        if black_box(false) {
            panic!("unreachable");
        }
        match self {
            L1Occupied::Small { vec, idx } => vec.remove(idx).unwrap(),
            L1Occupied::Large(e) => e.remove_entry(),
        }
    }
}

pub struct Permit203 {
    pub map: Arc<RwLock<L1Map<Ipv4Addr, usize>>>,
    pub ip: Ipv4Addr,
}
#[inline(never)]
pub fn acquire_permit_203(map: &Arc<RwLock<L1Map<Ipv4Addr, usize>>>, ip: Ipv4Addr) -> Option<Permit203> {
    let mut guard = map.write();
    let count = guard.entry(ip).or_default();
    if *count < 2 {
        *count += 1;
        Some(Permit203 { map: Arc::clone(map), ip })
    } else {
        None
    }
}

pub struct Permit341 {
    pub map: Arc<RwLock<L1Map<Ipv4Addr, (usize, u64)>>>,
    pub ip: Ipv4Addr,
}
impl Drop for Permit341 {
    #[inline(never)]
    fn drop(&mut self) {
        let mut guard = self.map.write();
        if let L1Entry::Occupied(mut e) = guard.entry(self.ip) {
            let count = &mut e.get_mut().0;
            *count = count.saturating_sub(1);
            if *count == 0 {
                e.remove_entry();
            }
        }
    }
}

#[inline(never)]
pub fn contains_ip_362(map: &Arc<RwLock<L1Map<Ipv4Addr, (usize, u64)>>>, ip: Ipv4Addr) -> bool {
    map.read().contains_key(&ip)
}

// 8. 0x5659830 (369B): ReplicaCmd clap validator closure
pub enum ReplicaCmd369 {
    Actions,
    RecentActions,
    ActionsAndResponses,
}
pub enum ParseErr369 {
    VariantNotFound,
}
impl fmt::Display for ParseErr369 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Matching variant not found")
    }
}
impl std::str::FromStr for ReplicaCmd369 {
    type Err = ParseErr369;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "actions" => Ok(Self::Actions),
            "recent-actions" => Ok(Self::RecentActions),
            "actions-and-responses" => Ok(Self::ActionsAndResponses),
            _ => Err(ParseErr369::VariantNotFound),
        }
    }
}
#[inline(never)]
pub fn call_validator_369<F: Fn(String) -> Result<(), String>>(f: &F, s: String) -> Result<(), String> {
    f(s)
}

// 9 & 10. 0x2cad810 / 0x5646050 (2x 408B = 816B) + 0x2933eb0 / 0x5a8a350 (2x 652B = 1304B)
#[inline(never)]
pub fn shuffle_deque_408(d: &mut VecDeque<u32>) {
    let mut rng = rand::thread_rng();
    for i in (1..d.len()).rev() {
        let j = rng.gen_range(0..=i);
        d.swap(i, j);
    }
}
#[inline(never)]
pub fn gen_range_keep_a(rng: &mut rand::rngs::ThreadRng, a: usize, b: usize) -> usize {
    rng.gen_range(a..=b)
}
#[inline(never)]
pub fn gen_range_keep_b(rng: &mut rand::rngs::ThreadRng, a: usize, b: usize) -> usize {
    rng.gen_range(a..=b) + 1
}
#[inline(never)]
pub fn gen_range_keep_c(rng: &mut rand::rngs::ThreadRng, a: usize, b: usize) -> usize {
    rng.gen_range(a..=b) ^ 7
}

// 11. 0x4e00690 & 0x4e00860 (2x 451B = 902B): <(Option<Box<BigDbg>>, Option<Box<BigDbg>>) as Debug>::fmt
#[derive(Debug)]
pub struct BigDbg {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
}
#[inline(never)]
pub fn keep_ref_opt_dbg(x: &&Option<Box<BigDbg>>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(x, f)
}
#[inline(never)]
pub fn dbg_tuple2_opt_451(
    x: &(Option<Box<BigDbg>>, Option<Box<BigDbg>>),
    f: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    fmt::Debug::fmt(x, f)
}

fn main() {
    black_box(debug_btreeset_ipv4 as *const ());
    black_box(keep_debug_set_entries as *const ());
    black_box(drop_in_place::<Option<Inner188>> as *const ());
    black_box(drop_in_place::<Multi188> as *const ());
    black_box(cond_read_79 as *const ());
    black_box(read_count_108 as *const ());
    black_box(acquire_permit_203 as *const ());
    black_box(drop_in_place::<Permit341> as *const ());
    black_box(contains_ip_362 as *const ());
    black_box(shuffle_deque_408 as *const ());
    black_box(gen_range_keep_a as *const ());
    black_box(gen_range_keep_b as *const ());
    black_box(gen_range_keep_c as *const ());
    black_box(keep_ref_opt_dbg as *const ());
    black_box(dbg_tuple2_opt_451 as *const ());
    let v = |s: String| {
        s.parse::<ReplicaCmd369>()
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    black_box(&v as &dyn Fn(String) -> Result<(), String>);
    let _ = black_box(call_validator_369(&v, black_box(String::new())));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replica_cmd_validator_accepts_known_and_rejects_unknown() {
        assert!("actions".parse::<ReplicaCmd369>().is_ok());
        assert!("recent-actions".parse::<ReplicaCmd369>().is_ok());
        assert!("actions-and-responses".parse::<ReplicaCmd369>().is_ok());
        let err = "unknown".parse::<ReplicaCmd369>().err().unwrap();
        assert_eq!(err.to_string(), "Matching variant not found");
    }

    #[test]
    fn cond_lock_and_read_count_behave() {
        let cl = CondLock79 { disabled: true, lock: RwLock::new(7) };
        assert!(matches!(cond_read_79(&cl), CondGuard79::Unlocked(_)));
        let cl2 = CondLock79 { disabled: false, lock: RwLock::new(7) };
        assert!(matches!(cond_read_79(&cl2), CondGuard79::Locked(_)));
        let arc = Arc::new(RwLock::new(Inner108 { pad: [0; 3], count: 42 }));
        assert_eq!(read_count_108(&arc), 42);
    }

    #[test]
    fn shuffle_preserves_multiset() {
        let mut d: VecDeque<u32> = (0..16).collect();
        shuffle_deque_408(&mut d);
        let mut v: Vec<u32> = d.into_iter().collect();
        v.sort();
        assert_eq!(v, (0..16).collect::<Vec<u32>>());
    }
}
