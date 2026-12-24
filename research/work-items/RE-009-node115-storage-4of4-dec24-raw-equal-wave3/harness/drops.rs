//! Drop glue of the snapshot enums of node #115 over one set of types, so that every callee has its real counterpart.
//! Layouts are those of RE-009-i3910-storage-snapshot-drops-wave2 and RE-009-i3910-storage-key-builders-wave1; the
//! second packet had stand-in element and value types. All names are descriptive. Compiled, never run.
extern crate jem_shim;

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use std::any::Any;
use std::collections::BTreeMap;
use std::hint::black_box;

pub struct Node168 {
    pub a: Vec<u8>,
    pub b: Vec<u8>,
    pub children: Vec<Node168>,
    pub c: Vec<u8>,
    pub pad: [u64; 9],
}

#[repr(u64)]
pub enum Elem208 {
    A([u64; 3], Node168),
    B(Node168, [u64; 4]),
}

#[repr(u64)]
pub enum Elem200 {
    A([u64; 3], Node168),
    B(Node168, [u64; 3]),
}

pub enum Swap<E> {
    Two([Vec<E>; 2]),
    Three([Vec<E>; 2], Vec<E>),
}

pub enum TrioOrPair<E> {
    Three([Vec<E>; 2], Vec<E>),
    Two([Vec<E>; 2]),
}

fn keep<E: 'static>() {
    let mut map: BTreeMap<String, Swap<E>> = BTreeMap::new();
    map.insert(String::new(), Swap::Two([Vec::new(), Vec::new()]));
    let objects: Vec<Box<dyn Any>> = vec![
        Box::new(map.into_iter()),
        Box::new(Swap::<E>::Two([Vec::new(), Vec::new()])),
        Box::new(TrioOrPair::<E>::Three([Vec::new(), Vec::new()], Vec::new())),
        Box::new(Vec::<E>::new()),
    ];
    black_box(objects);
}

fn main() {
    keep::<Elem208>();
    keep::<Elem200>();
}
