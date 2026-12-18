//! Layout stand-ins of the exploration crate, kept whole for `copies_e0`, `copies_f0` and `copies_f1`: these probes
//! were recovered from that crate, and changing the file they include could change their codegen-unit grouping.
//! Only `trees!`, `One`, `R2`, `Bytes`, `Words` and `AddressChoice` are used.
pub use crate::l1_map::L1Map;
pub use std::collections::{BTreeMap, VecDeque};
pub use std::hint::black_box;
pub use std::num::{NonZeroU32, NonZeroU64};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

#[derive(Clone, Copy)]
pub struct Words<const N: usize>([u64; N]);

/// Declaration order is memory order.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair<A, B>(A, B);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressChoice { A(Bytes<20>), B(Bytes<20>), C }

/// One byte, three ordered values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Three { A, B, C }

// `remove` and `get_mut` have two callers each, so they stay separate functions.
macro_rules! operations {
    ($($name:ident: $key:ty => $value:ty;)*) => {
        $(pub mod $name {
            use $crate::layouts::*;
            type Map = L1Map<$key, $value>;
            type Tree = BTreeMap<$key, $value>;
            type Row = ($key, $value);
            pub fn remove(map: &mut Map, key: &$key) -> Option<$value> { map.remove(key) }
            pub fn remove_again(map: &mut Map, key: &$key) { $crate::layouts::black_box(map.remove(key)); }
            pub fn has(map: &mut Map, key: &$key) -> bool { map.get_mut(key).is_some() }
            pub fn get_mut<'a>(map: &'a mut Map, key: &$key) -> Option<&'a mut $value> {
                $crate::layouts::black_box(1u8);
                map.get_mut(key)
            }
            pub fn get<'a>(map: &'a Map, key: &$key) -> Option<&'a $value> { map.get(key) }
            pub fn discard(map: Map) { drop(map) }
            pub fn tree_pop_first(tree: &mut Tree) -> Option<Row> { tree.pop_first() }
            pub fn tree_pop_last(tree: &mut Tree) -> Option<Row> { tree.pop_last() }
            pub fn tree_insert(tree: &mut Tree, key: $key, value: $value) -> Option<$value> { tree.insert(key, value) }
            pub fn tree_remove(tree: &mut Tree, key: &$key) -> Option<$value> { tree.remove(key) }
            pub fn ring_push_back(ring: &mut VecDeque<Row>, row: Row) { ring.push_back(row) }
            pub fn ring_remove(ring: &mut VecDeque<Row>, index: usize) -> Option<Row> { ring.remove(index) }
            pub fn ring_push_front(ring: &mut VecDeque<Row>, row: Row) { ring.push_front(row) }
            pub fn tree_rows(tree: Tree) -> Vec<Row> { tree.into_iter().collect() }
            pub fn ring_rows(ring: VecDeque<Row>) -> Vec<Row> { ring.into_iter().collect() }
            pub fn tree_from_rows(rows: Vec<Row>) -> Tree { rows.into_iter().collect() }
            pub fn sort_rows(rows: &mut Vec<Row>) { rows.sort_by(|a, b| a.0.cmp(&b.0)) }
            pub fn push_row(rows: &mut Vec<Row>, row: Row) { rows.push(row) }
            pub fn map_from_rows(rows: Vec<Row>) -> Map {
                let mut map = L1Map::default();
                for (key, value) in rows {
                    map.insert(key, value);
                }
                map
            }
        })*
        pub fn main() {
            $(
                $crate::layouts::black_box($name::remove as *const ());
                $crate::layouts::black_box($name::remove_again as *const ());
                $crate::layouts::black_box($name::has as *const ());
                $crate::layouts::black_box($name::get_mut as *const ());
                $crate::layouts::black_box($name::get as *const ());
                $crate::layouts::black_box($name::discard as *const ());
                $crate::layouts::black_box($name::tree_pop_first as *const ());
                $crate::layouts::black_box($name::tree_pop_last as *const ());
                $crate::layouts::black_box($name::tree_insert as *const ());
                $crate::layouts::black_box($name::tree_remove as *const ());
                $crate::layouts::black_box($name::ring_push_back as *const ());
                $crate::layouts::black_box($name::ring_remove as *const ());
                $crate::layouts::black_box($name::ring_push_front as *const ());
                $crate::layouts::black_box($name::tree_rows as *const ());
                $crate::layouts::black_box($name::ring_rows as *const ());
                $crate::layouts::black_box($name::tree_from_rows as *const ());
                $crate::layouts::black_box($name::sort_rows as *const ());
                $crate::layouts::black_box($name::push_row as *const ());
                $crate::layouts::black_box($name::map_from_rows as *const ());
            )*
        }
    };
}

macro_rules! copies {
    ($($name:ident: $key:ty => $value:ty;)*) => {
        $(pub mod $name {
            use $crate::layouts::*;
            type Map = L1Map<$key, $value>;
            type Tree = BTreeMap<$key, $value>;
            type Row = ($key, $value);
            pub fn tree(tree: &Tree) -> Tree { tree.clone() }
            pub fn ring(ring: &VecDeque<Row>) -> VecDeque<Row> { ring.clone() }
            pub fn rows(rows: &Vec<Row>) -> Vec<Row> { rows.clone() }
            pub fn map(map: &Map) -> Map { map.clone() }
            pub fn tree_rows(tree: &Tree) -> Vec<Row> { tree.iter().map(|(k, v)| (k.clone(), v.clone())).collect() }
            pub fn tree_values(tree: &Tree) -> Vec<$value> { tree.values().cloned().collect() }
            pub fn tree_keys(tree: &Tree) -> Vec<$key> { tree.keys().cloned().collect() }
            pub fn map_keys(map: &Map) -> Vec<$key> { map.into_iter().map(|(k, _)| k.clone()).collect() }
            pub fn map_values(map: &Map) -> Vec<$value> { map.into_iter().map(|(_, v)| v.clone()).collect() }
        })*
        pub fn main() {
            $(
                $crate::layouts::black_box($name::tree as *const ());
                $crate::layouts::black_box($name::ring as *const ());
                $crate::layouts::black_box($name::rows as *const ());
                $crate::layouts::black_box($name::map as *const ());
                $crate::layouts::black_box($name::tree_rows as *const ());
                $crate::layouts::black_box($name::tree_values as *const ());
                $crate::layouts::black_box($name::tree_keys as *const ());
                $crate::layouts::black_box($name::map_keys as *const ());
                $crate::layouts::black_box($name::map_values as *const ());
            )*
        }
    };
}

/// One field, derived copy.
#[derive(Clone)]
pub struct One<T>(pub T);
/// Two nested single-field structures.
pub type OneOne<T> = One<One<T>>;

/// A copy that goes through a match result.
pub enum Either<A, B> { Left(A), Right(B) }
impl<A: Clone, B: Clone> Clone for Either<A, B> {
    fn clone(&self) -> Self {
        let copy = match self { Self::Left(a) => Self::Left(a.clone()), Self::Right(b) => Self::Right(b.clone()) };
        copy
    }
}

macro_rules! rings {
    ($($name:ident: $key:ty => $value:ty;)*) => {
        $(pub mod $name {
            use $crate::layouts::*;
            pub fn ring(ring: &VecDeque<($key, $value)>) -> VecDeque<($key, $value)> { ring.clone() }
        })*
        pub fn main() { $($crate::layouts::black_box($name::ring as *const ());)* }
    };
}
macro_rules! trees {
    ($($name:ident: $key:ty => $value:ty;)*) => {
        $(pub mod $name {
            use $crate::layouts::*;
            pub fn map(map: &L1Map<$key, $value>) -> L1Map<$key, $value> { map.clone() }
        })*
        pub fn main() { $($crate::layouts::black_box($name::map as *const ());)* }
    };
}

#[derive(Clone)]
pub struct R2<A, B>(pub A, pub B);
#[derive(Clone)]
pub struct R3<A, B, C>(pub A, pub B, pub C);
#[derive(Clone)]
pub struct R4<A, B, C, D>(pub A, pub B, pub C, pub D);
