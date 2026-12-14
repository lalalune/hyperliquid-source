use std::num::{NonZeroU32, NonZeroU64};
macro_rules! cases {
    ($($name:ident: $k:ty, $v:ty;)*) => {
        $(
            #[allow(non_snake_case)]
            mod $name {
                use super::*;
                pub(super) static ENTRY: for<'a> fn(&'a mut L1Map<$k, $v>, $k)
                    -> node115_base::l1_map::Entry<'a, $k, $v> = L1Map::entry;
            }
        )*
        pub fn extra() { $(black_box(&$name::ENTRY);)* }
    };
}
cases! {
    CASE181: [u8; 20], (NonZeroU64, [u64; 2]);
    CASE182: [u8; 20], (NonZeroU64, [u64; 5]);
    CASE183: [u8; 20], (NonZeroU32, [u32; 2]);
    CASE184: u64, (NonZeroU32, [u32; 2]);
    CASE185: [u8; 20], Bundle;
}
#[repr(C)]
#[allow(dead_code)]
struct Body {
    a: [u64; 5],
    words: Vec<u64>,
    b: [u64; 2],
    blocks: Option<Vec<[u64; 4]>>,
    c: [u64; 12],
}

#[allow(dead_code)]
enum Tagged {
    First(Body),
    Second(Body),
    Third(u64, Body),
}

#[allow(dead_code)]
struct Bundle {
    set: BTreeMap<u64, ()>,
    queue: VecDeque<u64>,
    rows: L1Map<u64, Tagged>,
}
