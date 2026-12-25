//! Fillers: they only weigh on the codegen unit of their self type.
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box as b;
pub struct Mark;
pub trait Weight {
    fn weight(x: u64);
}
macro_rules! fill {
    ($x:ident $($n:literal)*) => { $( b($x ^ $n); b($x + $n); b($x | $n); b($x * ($n + 3)); b($x >> ($n & 7)); )* };
}
macro_rules! weight {
    ($c:ident $t:ty) => {
        #[cfg($c)]
        impl Weight for $t {
            #[inline(never)]
            fn weight(x: u64) {
                fill!(x 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
                fill!(x 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80);
                fill!(x 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115);
            }
        }
    };
}
weight!(f1 Vec<Mark>);
#[cfg(g1)]
#[inline(never)]
pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn keep() {
    #[cfg(g1)]
    b(other_tree as *const ());
    #[cfg(f1)]
    b(<Vec<Mark> as Weight>::weight as *const ());
}
