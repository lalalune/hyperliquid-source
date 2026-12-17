#![forbid(unsafe_code)]

use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

static SINK: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
fn external_sink(x: u64) {
    SINK.fetch_add(x, Ordering::Relaxed);
    if black_box(x) == 0x1234 {
        panic!("sink");
    }
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// 96-byte `(K96, V96)` entry layout matching the four 202-byte `abci`
/// `drop_in_place<L1Map<K, V>>` FDEs (`0x2930210`, `0x2930b30`, `0x53d9b80`, `0x53da3d0`):
/// out-of-line `<VecDeque as Drop>::drop` + out-of-line `btree_map::IntoIter::drop`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K96(pub [u8; 32]);

pub struct V96 {
    pub data: [u64; 8],
}

impl Drop for V96 {
    #[inline(always)]
    fn drop(&mut self) {
        if self.data[0] != 0 {
            external_sink(self.data[0]);
        }
        if self.data[1] != 0 {
            external_sink(self.data[1]);
        }
        if self.data[2] != 0 {
            external_sink(self.data[2]);
        }
    }
}

#[inline(never)]
pub fn it96_a(it: btree_map::IntoIter<K96, V96>) {
    drop(it);
}

#[inline(never)]
pub fn it96_b(it: btree_map::IntoIter<K96, V96>) {
    drop(it);
}

/// 80-byte `(K80, V80)` entry layout matching the four 309-byte `abci`
/// `drop_in_place<L1Map<K, V>>` FDEs (`0x2930f20`, `0x29315e0`, `0x53da7c0`, `0x53dae80`):
/// inlined `VecDeque::Dropper` calling out-of-line `drop_in_place<[(K, V)]>` twice +
/// out-of-line `btree_map::IntoIter::drop`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K80(pub [u8; 16]);

pub struct V80 {
    pub data: [u64; 8],
}

impl Drop for V80 {
    #[inline(always)]
    fn drop(&mut self) {
        if self.data[0] != 0 {
            external_sink(self.data[0]);
        }
        if self.data[1] != 0 {
            external_sink(self.data[1]);
        }
        if self.data[2] != 0 {
            external_sink(self.data[2]);
        }
        if self.data[3] != 0 {
            external_sink(self.data[3]);
        }
    }
}

#[inline(never)]
pub fn it80_a(it: btree_map::IntoIter<K80, V80>) {
    drop(it);
}

#[inline(never)]
pub fn it80_b(it: btree_map::IntoIter<K80, V80>) {
    drop(it);
}

#[inline(never)]
pub fn slc80_a(v: Box<[(K80, V80)]>) {
    drop(v);
}

#[inline(never)]
pub fn slc80_b(v: Box<[(K80, V80)]>) {
    drop(v);
}

fn make_dyn<T: Send + 'static>(x: T) -> Box<dyn Send> {
    Box::new(x)
}

fn main() {
    black_box(make_dyn(L1Map::<K96, V96>::Small(VecDeque::new())));
    it96_a(black_box(BTreeMap::new()).into_iter());
    it96_b(black_box(BTreeMap::new()).into_iter());

    black_box(make_dyn(L1Map::<K80, V80>::Small(VecDeque::new())));
    it80_a(black_box(BTreeMap::new()).into_iter());
    it80_b(black_box(BTreeMap::new()).into_iter());
    slc80_a(black_box(Vec::new().into_boxed_slice()));
    slc80_b(black_box(Vec::new().into_boxed_slice()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn entry_strides_and_l1map_niche_sizes() {
        assert_eq!(size_of::<(K96, V96)>(), 96);
        assert_eq!(size_of::<(K80, V80)>(), 80);
        assert_eq!(size_of::<L1Map<K96, V96>>(), 32);
        assert_eq!(size_of::<L1Map<K80, V80>>(), 32);
    }

    #[test]
    fn small_and_large_drop_paths_run_element_destructors() {
        let before = SINK.load(Ordering::Relaxed);
        {
            let mut dq = VecDeque::new();
            dq.push_back((K96([1; 32]), V96 { data: [10, 20, 0, 0, 0, 0, 0, 0] }));
            let _m = L1Map::Small(dq);
        }
        {
            let mut bt = BTreeMap::new();
            bt.insert(K80([2; 16]), V80 { data: [30, 0, 40, 0, 0, 0, 0, 0] });
            let _m = L1Map::Large(bt);
        }
        assert!(SINK.load(Ordering::Relaxed) >= before + 100);
    }
}
