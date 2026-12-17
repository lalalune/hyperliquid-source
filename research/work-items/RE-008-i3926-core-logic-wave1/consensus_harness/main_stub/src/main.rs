#![forbid(unsafe_code)]
#![allow(dead_code)]

use l1_stub::{ExtDropA, ExtDropB};
use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::Arc;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum L1MapIntoIter<K, V> {
    Small(std::collections::vec_deque::IntoIter<(K, V)>),
    Large(std::collections::btree_map::IntoIter<K, V>),
}

pub struct DropLeaf<const N: usize> {
    pub bytes: [u8; N],
}

impl<const N: usize> Drop for DropLeaf<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) { panic!("unwind"); }
        black_box(&mut self.bytes);
    }
}

#[repr(C)]
pub struct BoxInner376 {
    pub v: Vec<[u8; 32]>,
    pub d: DropLeaf<352>,
}

#[repr(C)]
pub struct TupleVecArcDrop {
    pub v: Vec<u8>,
    pub a: Arc<ExtDropA>,
    pub d: DropLeaf<8>,
}

#[repr(C)]
pub struct Triplet448 {
    pub a: DropLeaf<448>,
    pub b: DropLeaf<448>,
    pub c: DropLeaf<448>,
}

#[repr(C)]
pub struct PairNoDropL1Map<const N: usize> {
    pub head: [u64; 3],
    pub map: L1Map<[u8; 8], DropLeaf<N>>,
}

#[repr(C)]
pub struct TripletArc {
    pub a: Arc<ExtDropA>,
    pub b: Arc<ExtDropB>,
    pub c: Arc<ExtDropB>,
}

#[inline(never)]
fn emit_drop_vtable<T: 'static>(x: T) {
    let b: Box<dyn Any> = Box::new(x);
    black_box(b);
}

#[inline(never)]
fn drop_box_376(b: Box<BoxInner376>) {
    drop(b);
}

#[inline(never)]
fn mk_into_iter<K, V>(m: L1Map<K, V>) -> L1MapIntoIter<K, V> {
    match m {
        L1Map::Small(d) => L1MapIntoIter::Small(d.into_iter()),
        L1Map::Large(b) => L1MapIntoIter::Large(b.into_iter()),
    }
}

fn main() {
    l1_stub::touch_arcs();
    emit_drop_vtable(L1Map::<[u8; 16], [u8; 16]>::Small(VecDeque::new()));
    emit_drop_vtable(L1Map::<[u8; 64], [u8; 64]>::Small(VecDeque::new()));
    emit_drop_vtable(Some(L1Map::<[u8; 16], [u8; 16]>::Small(VecDeque::new())));
    emit_drop_vtable(mk_into_iter(L1Map::<u64, [u8; 16]>::Small(VecDeque::new())));
    emit_drop_vtable(mk_into_iter(L1Map::<[u8; 20], u64>::Small(VecDeque::new())));
    drop_box_376(black_box(Box::new(BoxInner376 { v: Vec::new(), d: DropLeaf { bytes: [0; 352] } })));
    emit_drop_vtable(VecDeque::<DropLeaf<400>>::new());
    emit_drop_vtable(VecDeque::<DropLeaf<616>>::new());
    emit_drop_vtable(TupleVecArcDrop {
        v: Vec::new(),
        a: Arc::new(ExtDropA([0; 8])),
        d: DropLeaf { bytes: [0; 8] },
    });
    emit_drop_vtable(Triplet448 {
        a: DropLeaf { bytes: [0; 448] },
        b: DropLeaf { bytes: [0; 448] },
        c: DropLeaf { bytes: [0; 448] },
    });
    emit_drop_vtable(L1Map::<u64, DropLeaf<96>>::Small(VecDeque::new()));
    emit_drop_vtable(L1Map::<u64, DropLeaf<112>>::Small(VecDeque::new()));
    emit_drop_vtable(L1Map::<u64, DropLeaf<192>>::Small(VecDeque::new()));
    emit_drop_vtable(L1Map::<u64, DropLeaf<88>>::Small(VecDeque::new()));
    emit_drop_vtable(PairNoDropL1Map::<240> { head: [0; 3], map: L1Map::Small(VecDeque::new()) });
    emit_drop_vtable(PairNoDropL1Map::<608> { head: [0; 3], map: L1Map::Small(VecDeque::new()) });
    emit_drop_vtable(TripletArc {
        a: Arc::new(ExtDropA([0; 8])),
        b: Arc::new(ExtDropB([0; 8])),
        c: Arc::new(ExtDropB([0; 8])),
    });
}
