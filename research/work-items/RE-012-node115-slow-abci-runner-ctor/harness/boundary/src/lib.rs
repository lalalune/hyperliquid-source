//! Functions and statics that node 115 reaches through GOT slots from the slow ABCI runner constructor
//! (0x5649680). Their bodies are not compared; only the call shape and the types matter.
use rayon_core::ThreadPool;
use std::{collections::{BTreeMap, VecDeque}, hint::black_box, marker::PhantomData, sync::atomic::AtomicBool};

/// base/src/l1_map: a VecDeque of pairs while small, a BTreeMap when large.
#[derive(Clone)]
pub enum L1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    /// Out of line in node 115 (0x4d56560, 0x4d54eb0); its body is compared elsewhere (RE-001-i3919-l1map-from-iter-more).
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut rows: Vec<(K, V)> = iter.into_iter().collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.len() <= 64 { L1Map::Small(rows.into()) } else { L1Map::Large(rows.into_iter().collect()) }
    }
}

/// Layout representative of the second threshold value type (node 115 has two 24-byte-row instances).
#[derive(Clone, Copy)]
pub struct Secs(pub f64);

pub type Primary = L1Map<&'static str, f64>;
pub type Secondary = L1Map<&'static str, Secs>;

/// Byte at 0x64fdc1c, read through GOT slot 0x64e5bf8.
pub static PROFILING: AtomicBool = AtomicBool::new(false);

/// build_worker_pool 0x1563a60 (GOT 0x64e1210).
#[inline(never)]
pub fn build_worker_pool(threads: usize, stack_mib: usize, name: &'static str) -> ThreadPool {
    black_box((stack_mib, name));
    rayon_core::ThreadPoolBuilder::new().num_threads(threads).build().unwrap()
}

/// 0x28-byte lock registration: constructor 0x154c700 (GOT 0x64e1078), drop 0x15516f0 (GOT 0x64e1088).
pub struct LockId {
    pub words: [u64; 5],
}

impl LockId {
    #[track_caller]
    #[inline(never)]
    pub fn new(name: String) -> Self {
        let l = std::panic::Location::caller();
        black_box((name, l));
        LockId { words: black_box([0; 5]) }
    }
}

impl Drop for LockId {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.words);
    }
}

/// 0x2a8-byte profile; constructor 0x47721f0 (GOT 0x64e5c00), drop glue 0x5620af0 (direct call).
pub struct Profile<K> {
    pub words: [u64; 85],
    _k: PhantomData<K>,
}

impl<K> Drop for Profile<K> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.words);
    }
}

#[inline(never)]
pub fn profile(name: &str, flag: bool, primary: Option<Primary>, secondary: Option<Secondary>) -> Profile<&'static str> {
    black_box((name, flag, primary, secondary));
    Profile { words: black_box([0; 85]), _k: PhantomData }
}
