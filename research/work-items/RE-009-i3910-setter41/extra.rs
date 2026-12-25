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
            black_box(std::ptr::drop_in_place::<Right> as unsafe fn(*mut Right));
            black_box(drop::<Left> as fn(Left));
            black_box(drop::<Right> as fn(Right));
        }};
    }
    type Names = BTreeSet<String>;
    black_box(Names::clone as fn(&Names) -> Names);
    black_box(drop::<Names> as fn(Names));
    black_box(std::ptr::drop_in_place::<Names> as unsafe fn(*mut Names));
    pair!(u8);
    pair!(u32);
    pair!(u64);
    pair!([u8; 20]);
}
