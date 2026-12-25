// MIT. Exercise only the public std collection API. The probe is compiled, never run.
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::path::PathBuf;

#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    macro_rules! keep {
        ($key:ty) => {{
            black_box(BTreeSet::<$key>::clone as fn(&BTreeSet<$key>) -> BTreeSet<$key>);
            black_box(BTreeMap::<$key, ()>::clone as fn(&BTreeMap<$key, ()>) -> BTreeMap<$key, ()>);
            black_box(drop::<BTreeSet<$key>> as fn(BTreeSet<$key>));
            black_box(drop::<BTreeMap<$key, ()>> as fn(BTreeMap<$key, ()>));
        }};
    }
    keep!(String);
    keep!(Vec<u8>);
    keep!(PathBuf);
    keep!(u64);
}
