#![forbid(unsafe_code)]
#![allow(non_camel_case_types)]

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

// 1-3. 203 B x 3: (VecDeque<Elem>, L1Map<K, ()>) at 0x2de6400, 0x2dd84b0, 0x2ddbc50
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K64(pub [u8; 64]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K24(pub [u8; 24]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K40(pub [u8; 40]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K32(pub [u8; 32]);

pub struct ConsPair203_64 {
    pub q: VecDeque<[u8; 32]>,
    pub m: L1Map<K64, ()>,
}
pub struct ConsPair203_24 {
    pub q: VecDeque<u64>,
    pub m: L1Map<K24, ()>,
}
pub struct ConsPair203_40 {
    pub q: VecDeque<u64>,
    pub m: L1Map<K40, ()>,
}

#[inline(never)]
pub fn d64_1(m: BTreeMap<K64, ()>) {
    for x in m {
        black_box(x);
    }
}
#[inline(never)]
pub fn d64_2(m: BTreeMap<K64, ()>) {
    for x in m {
        black_box(x);
    }
}
#[inline(never)]
pub fn d24_1(m: BTreeMap<K24, ()>) {
    for x in m {
        black_box(x);
    }
}
#[inline(never)]
pub fn d24_2(m: BTreeMap<K24, ()>) {
    for x in m {
        black_box(x);
    }
}
#[inline(never)]
pub fn d40_1(m: BTreeMap<K40, ()>) {
    for x in m {
        black_box(x);
    }
}
#[inline(never)]
pub fn d40_2(m: BTreeMap<K40, ()>) {
    for x in m {
        black_box(x);
    }
}
#[inline(never)]
pub fn d32_1(m: BTreeMap<K32, ()>) {
    for x in m {
        black_box(x);
    }
}
#[inline(never)]
pub fn d32_2(m: BTreeMap<K32, ()>) {
    for x in m {
        black_box(x);
    }
}

// 4. 200 B: drop_in_place<L1Map<K408, V408>> (stride 0x198 = 408 B) at 0x2de43e0
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K408(pub [u8; 32]);
pub struct V408 {
    pub data: [u64; 47],
}
impl Drop for V408 {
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
pub fn it408_a(it: btree_map::IntoIter<K408, V408>) {
    drop(it);
}
#[inline(never)]
pub fn it408_b(it: btree_map::IntoIter<K408, V408>) {
    drop(it);
}

// 5. 334 B: ([u64; 2], Vec<u8>, L1Map<K96b, V96b>) (stride 96 B) at 0x2df2fd0
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K96b(pub [u8; 32]);
pub struct V96b {
    pub data: [u64; 8],
}
impl Drop for V96b {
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
#[repr(C)]
pub struct Cons334 {
    pub pad: [u64; 2],
    pub s: Vec<u8>,
    pub m: L1Map<K96b, V96b>,
}
#[inline(never)]
pub fn it96b_a(it: btree_map::IntoIter<K96b, V96b>) {
    drop(it);
}
#[inline(never)]
pub fn it96b_b(it: btree_map::IntoIter<K96b, V96b>) {
    drop(it);
}
#[inline(never)]
pub fn slc96b_a(v: Box<[(K96b, V96b)]>) {
    drop(v);
}
#[inline(never)]
pub fn slc96b_b(v: Box<[(K96b, V96b)]>) {
    drop(v);
}

// 6. 353 B: (L1Map<K24o, ()>, BTreeMap<K32, ()>, BTreeMap<K32, ()>, TailDrop) at 0x24b3f00
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K24o(pub [u8; 24]);
pub struct TailDrop(pub u64, pub u64, pub u64);
impl Drop for TailDrop {
    #[inline(never)]
    fn drop(&mut self) {
        external_sink(self.0);
        external_sink(self.1);
        external_sink(self.2);
    }
}
#[repr(C)]
pub struct Cons353 {
    pub a: L1Map<K24o, ()>,
    pub b: BTreeMap<K32, ()>,
    pub c: BTreeMap<K32, ()>,
    pub d: TailDrop,
}
#[inline(never)]
pub fn bt24_1(m: BTreeMap<K24o, ()>) {
    drop(m);
}
#[inline(never)]
pub fn bt24_2(m: BTreeMap<K24o, ()>) {
    drop(m);
}

fn make_dyn<T: Send + 'static>(x: T) -> Box<dyn Send> {
    Box::new(x)
}

fn main() {
    black_box(make_dyn(ConsPair203_64 {
        q: VecDeque::new(),
        m: L1Map::Small(VecDeque::new()),
    }));
    black_box(make_dyn(ConsPair203_24 {
        q: VecDeque::new(),
        m: L1Map::Small(VecDeque::new()),
    }));
    black_box(make_dyn(ConsPair203_40 {
        q: VecDeque::new(),
        m: L1Map::Small(VecDeque::new()),
    }));
    d64_1(black_box(BTreeMap::new()));
    d64_2(black_box(BTreeMap::new()));
    d24_1(black_box(BTreeMap::new()));
    d24_2(black_box(BTreeMap::new()));
    d40_1(black_box(BTreeMap::new()));
    d40_2(black_box(BTreeMap::new()));
    d32_1(black_box(BTreeMap::new()));
    d32_2(black_box(BTreeMap::new()));

    black_box(make_dyn(L1Map::<K408, V408>::Small(VecDeque::new())));
    it408_a(black_box(BTreeMap::new()).into_iter());
    it408_b(black_box(BTreeMap::new()).into_iter());

    black_box(make_dyn(Cons334 {
        pad: [0; 2],
        s: Vec::new(),
        m: L1Map::Small(VecDeque::new()),
    }));
    it96b_a(black_box(BTreeMap::new()).into_iter());
    it96b_b(black_box(BTreeMap::new()).into_iter());
    slc96b_a(black_box(Vec::new().into_boxed_slice()));
    slc96b_b(black_box(Vec::new().into_boxed_slice()));

    black_box(make_dyn(Cons353 {
        a: L1Map::Small(VecDeque::new()),
        b: BTreeMap::new(),
        c: BTreeMap::new(),
        d: TailDrop(0, 0, 0),
    }));
    bt24_1(black_box(BTreeMap::new()));
    bt24_2(black_box(BTreeMap::new()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn consensus_drop_layouts_and_strides() {
        assert_eq!(size_of::<(K408, V408)>(), 408);
        assert_eq!(size_of::<(K96b, V96b)>(), 96);
        assert_eq!(size_of::<ConsPair203_64>(), 64);
        assert_eq!(size_of::<ConsPair203_24>(), 64);
        assert_eq!(size_of::<ConsPair203_40>(), 64);
        assert_eq!(size_of::<Cons334>(), 72);
        assert_eq!(size_of::<Cons353>(), 104);
    }

    #[test]
    fn consensus_drop_destructors_execute() {
        let before = SINK.load(Ordering::Relaxed);
        {
            let _c = Cons353 {
                a: L1Map::Small(VecDeque::new()),
                b: BTreeMap::new(),
                c: BTreeMap::new(),
                d: TailDrop(5, 7, 11),
            };
        }
        assert!(SINK.load(Ordering::Relaxed) >= before + 23);
    }
}
