#![forbid(unsafe_code)]
use std::any::Any;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

// 1. S614 (4x614 B = 2,456 B)
pub enum SmallVec40OrBTreeP {
    Small(Vec<[u8; 40]>, u64),
    Large(BTreeMap<u64, [u64; 3]>),
}
pub enum SmallVec56OrBTreeP {
    Small(Vec<[u8; 56]>, u64),
    Large(BTreeMap<u64, [u64; 5]>),
}
pub struct ThreeVecs16 {
    pub v1: Vec<[u8; 16]>,
    pub v2: Vec<[u8; 16]>,
    pub v3: Vec<[u8; 16]>,
}
#[repr(C)]
pub struct OuterT3 {
    pub _pad0: [u64; 2],
    pub inner: ThreeVecs16,
    pub _pad1: u64,
}
pub struct S614 {
    pub m1: SmallVec40OrBTreeP,
    pub t3: OuterT3,
    pub _p48: [u64; 6],
    pub m2: BTreeMap<u64, [u64; 2]>,
    pub m3: SmallVec56OrBTreeP,
}

// Cross-crate Arc payloads with unwinding Drop so Arc::drop_slow is a GOT call
pub struct ArcPayA(pub String);
impl Drop for ArcPayA {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&self.0);
    }
}
pub struct ArcPayB(pub Vec<u64>);
impl Drop for ArcPayB {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&self.0);
    }
}
pub struct ArcPayC(pub [String; 2]);
impl Drop for ArcPayC {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&self.0);
    }
}

#[inline(never)]
pub fn touch_arcs(a: Arc<ArcPayA>, b: Arc<ArcPayB>, c: Arc<ArcPayC>) {
    black_box((a, b, c));
}

#[inline(never)]
pub fn exercise_dep(flag: bool) {
    let mut b2: BTreeMap<u64, [u64; 2]> = BTreeMap::new();
    b2.insert(1, [0; 2]);
    black_box(b2.into_iter().next());
    let mut b3: BTreeMap<u64, [u64; 3]> = BTreeMap::new();
    b3.insert(1, [0; 3]);
    black_box(b3.into_iter().next());
    let mut b5: BTreeMap<u64, [u64; 5]> = BTreeMap::new();
    b5.insert(1, [0; 5]);
    black_box(b5.into_iter().next());
    let pin = |x: Box<dyn Any>| {
        black_box(x);
    };
    pin(Box::new(ThreeVecs16 {
        v1: vec![[0; 16]],
        v2: vec![[0; 16]],
        v3: vec![[0; 16]],
    }));
    pin(Box::new(SmallVec56OrBTreeP::Small(vec![[0; 56]], 0)));
    pin(Box::new(SmallVec56OrBTreeP::Large(BTreeMap::new())));
    let mut m1b = BTreeMap::new();
    m1b.insert(1, [0; 3]);
    let mut m2b = BTreeMap::new();
    m2b.insert(1, [0; 2]);
    let mut m3b = BTreeMap::new();
    m3b.insert(1, [0; 5]);
    pin(Box::new(S614 {
        m1: if flag {
            SmallVec40OrBTreeP::Small(vec![[0; 40]], 0)
        } else {
            SmallVec40OrBTreeP::Large(m1b)
        },
        t3: OuterT3 {
            _pad0: [0; 2],
            inner: ThreeVecs16 {
                v1: vec![[0; 16]],
                v2: vec![[0; 16]],
                v3: vec![[0; 16]],
            },
            _pad1: 0,
        },
        _p48: [0; 6],
        m2: m2b,
        m3: if flag {
            SmallVec56OrBTreeP::Small(vec![[0; 56]], 0)
        } else {
            SmallVec56OrBTreeP::Large(m3b)
        },
    }));
}
