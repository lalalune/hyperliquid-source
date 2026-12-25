// MIT. Use only ordinary monomorphizations of public map and set clone.
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    macro_rules! pair {
        ($key:ty) => {{
            type Left = BTreeMap<$key, String>;
            type Right = BTreeMap<String, $key>;
            black_box(Left::clone as fn(&Left) -> Left);
            black_box(Right::clone as fn(&Right) -> Right);
            type Drain = std::collections::btree_map::IntoIter<String, $key>;
            black_box(drop::<Drain> as fn(Drain));
            black_box(Drain::next as fn(&mut Drain) -> _);
            type SameLayout = BTreeMap<Vec<u8>, $key>;
            black_box(drop::<SameLayout> as fn(SameLayout));
            black_box(SameLayout::clone as fn(&SameLayout) -> SameLayout);
        }};
    }
    type Names = BTreeSet<String>;
    black_box(Names::clone as fn(&Names) -> Names);
    type Drain = std::collections::btree_set::IntoIter<String>;
    black_box(drop::<Drain> as fn(Drain));
    black_box(Drain::next as fn(&mut Drain) -> _);
    type Buffers = BTreeSet<Vec<u8>>;
    black_box(drop::<Buffers> as fn(Buffers));
    black_box(Buffers::clone as fn(&Buffers) -> Buffers);
    pair!(u8);
    pair!(u32);
    pair!(u64);
    pair!([u8; 20]);
}
