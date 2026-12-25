//! Other users of the B-tree code. They claim nothing about the node; they only set the sizes of the codegen units.
use std::collections::BTreeMap;

macro_rules! users {
    ($($name:ident $words:literal)*) => {
        $(#[inline(never)]
        pub fn $name(map: &mut BTreeMap<u32, [u32; $words]>, x: u32) {
            map.insert(x, [x; $words]);
            map.pop_first();
            map.remove(&x);
        })*
        pub fn run() {
            $(std::hint::black_box($name as fn(_, _));)*
        }
    };
}
users!(a 3 b 4 c 5 d 6);
