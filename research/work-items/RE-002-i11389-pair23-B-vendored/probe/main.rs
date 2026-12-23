mod alloc;
use std::hint::black_box;
use std::num::NonZeroU32;
use indexmap::IndexMap;

#[derive(Clone)]
#[allow(dead_code)]
struct Record {
    notionals: (u64, u64),
    sizes: (u64, u64),
    position: i64,
    price: u64,
    leverage: NonZeroU32,
}

#[derive(Clone)]
struct SeqMap<K,V>(IndexMap<K,V>);

fn emit<V: Clone>() {
    black_box(SeqMap::<u64,V>::clone as *const ());
}

fn main() {
    emit::<Record>();
    emit::<String>();
    emit::<Vec<String>>();
    emit::<(String, [u64;4])>();
    emit::<(String, [u64;9])>();
    emit::<(String, [u64;2])>();
    emit::<(String, [u64;6])>();
    emit::<(String, [u64;8])>();
}
