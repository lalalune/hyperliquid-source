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
#[derive(Clone)]
pub struct Id(String);
#[derive(Clone, Copy)]
pub enum Hint {
    DateTime,
    Date,
    Text,
    Short,
    Perp,
    UInt,
    Decimal,
}
#[derive(Clone)]
pub struct Side([String; 2]);
#[derive(Clone)]
pub enum Role {
    Single(Side),
    Question,
    Child(Id),
}
type Inner = Members<String, Hint>;
#[derive(Clone)]
pub struct Template(Role, String, String, Inner);
type Outer = VecDeque<(Id, Template)>;
fn main() {
    black_box(Outer::clone as *const ());
    black_box(drop_in_place::<Outer> as *const ());
    black_box(Template::clone as *const ());
}
