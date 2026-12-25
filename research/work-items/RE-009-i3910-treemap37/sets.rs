// MIT. Pure std collection users, independent of registry code.
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::path::PathBuf;

#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    macro_rules! use_type {
        ($k:ty) => {{
            black_box(BTreeSet::<$k>::insert as fn(&mut BTreeSet<$k>, $k) -> bool);
            black_box(BTreeSet::<$k>::remove::<$k> as fn(&mut BTreeSet<$k>, &$k) -> bool);
            black_box(BTreeMap::<$k, ()>::insert as fn(&mut BTreeMap<$k, ()>, $k, ()) -> Option<()>);
            black_box(BTreeMap::<$k, ()>::remove::<$k> as fn(&mut BTreeMap<$k, ()>, &$k) -> Option<()>);
        }};
    }
    use_type!(String);
    use_type!(Vec<u8>);
    use_type!(PathBuf);
}
