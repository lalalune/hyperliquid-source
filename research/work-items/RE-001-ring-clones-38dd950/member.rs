#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
};
#[derive(Clone)]
pub enum Members<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
type Address = [u8; 20];
type Inner = Members<Address, u64>;
#[derive(Clone)]
pub struct Value(Inner, Address, Address);
type Outer = VecDeque<([u8; 32], Value)>;
fn main() {
    black_box(Outer::clone as *const ());
    black_box(drop_in_place::<Outer> as *const ());
    black_box(drop_in_place::<Inner> as *const ());
}
