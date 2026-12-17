use node115_oracle_nested_keys::{
    Address, Map,
    native_filter::{Value, Walk},
};
use std::{collections::btree_map::Iter, hint::black_box};

fn main() {
    black_box(Iter::<u64, Value>::next as *const ());
    black_box(Iter::<Address, Map<u64, Value>>::next as *const ());
    black_box(Iter::<u64, [u64; 13]>::next as *const ());
    black_box(Walk::next as *const ());
}
