//! ThinLTO layout probes for the node #115 direct removal paths.
use node115_base::l1_map::L1Map;
use std::cmp::Reverse;
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Priority(Reverse<u32>, u64);

type Inner = L1Map<u64, [u64; 3]>;
type Entries = Vec<L1Map<u64, [u64; 75]>>;
macro_rules! retain {
    ($($name:ident: $k:ty, $v:ty;)*) => {
        $(
            #[unsafe(no_mangle)]
            static $name: fn(&mut L1Map<$k, $v>, &$k) -> Option<$v> = L1Map::remove;
        )*
        fn main() {
            $(
                black_box(&$name);
                black_box(std::ptr::drop_in_place::<$v> as unsafe fn(*mut $v));
            )*
        }
    };
}
retain! {
    // Equal outer functions can disagree on search order.
    CASE000: (Reverse<u32>, u64), u64;
    CASE001: Priority, u64;
    CASE002: (u32, u64), u64;
    CASE003: (u64, u32), u64;
    CASE016: u64, u64;
    CASE022: [u8; 20], [u64; 3];
    CASE023: [u8; 20], L1Map<u64, u64>;
    CASE024: [u8; 20], (u64, u64);
    CASE040: u64, std::num::NonZeroU64;
    CASE083: [u8; 20], Entries;
    CASE097: [u8; 20], (Inner, u64);
    CASE107: [u8; 20], L1Map<u64, [u64; 11]>;
    CASE108: [u8; 20], L1Map<u64, [u64; 3]>;
    CASE120: u64, [u32; 4];
    CASE121: u64, [u8; 16];
    CASE139: [u8; 20], Vec<u8>;
    CASE141: u64, [u8; 32];
    CASE146: [u8; 20], L1Map<u64, [u64; 5]>;
    CASE200: [u8; 32], ();
    CASE201: [u8; 20], (Vec<u8>, u64, u64);
    CASE202: [u8; 20], (Vec<u8>, u64);
    CASE203: [u8; 20], (Vec<u8>, Vec<u8>);
    CASE204: [u8; 20], Vec<i8>;
    CASE205: [u8; 20], L1Map<[u8; 20], u64>;
    // Vary the stride of the inner map without changing the outer value size.
    CASE144: [u8; 20], L1Map<u64, [u64; 2]>;
    CASE145: [u8; 20], L1Map<u64, [u64; 4]>;
    CASE147: [u8; 20], L1Map<u64, [u64; 6]>;
    CASE148: [u8; 20], L1Map<u64, [u64; 7]>;
    CASE149: [u8; 20], L1Map<u64, [u64; 8]>;
    CASE150: [u8; 20], L1Map<u64, [u64; 9]>;
    CASE151: [u8; 20], L1Map<u64, [u64; 10]>;
    CASE152: [u8; 20], L1Map<u64, [u64; 12]>;
    CASE153: [u8; 20], L1Map<u64, [u64; 13]>;
    CASE154: [u8; 20], L1Map<u64, [u64; 14]>;
    CASE155: [u8; 20], L1Map<u64, [u64; 15]>;
    CASE156: [u8; 20], L1Map<u64, [u64; 16]>;
    CASE157: [u8; 20], L1Map<[u8; 20], [u64; 1]>;
    CASE158: [u8; 20], L1Map<[u8; 20], [u64; 2]>;
    CASE159: [u8; 20], L1Map<[u8; 20], [u64; 3]>;
    CASE160: [u8; 20], L1Map<[u8; 20], [u64; 4]>;
    CASE161: [u8; 20], L1Map<[u8; 20], [u64; 5]>;
    CASE162: [u8; 20], L1Map<[u8; 20], [u64; 6]>;
    CASE163: [u8; 20], L1Map<[u8; 20], [u64; 8]>;
    CASE164: [u8; 20], L1Map<[u8; 20], [u64; 9]>;
    CASE165: [u8; 20], L1Map<[u8; 20], [u64; 11]>;
    CASE166: [u8; 20], L1Map<[u8; 20], [u64; 13]>;
    CASE210: [u8; 20], (L1Map<u64, [u64; 5]>, u64);
    CASE211: [u8; 20], (L1Map<u64, u64>, u64);
    CASE212: [u8; 20], (L1Map<[u8; 20], u64>, u64);
    CASE213: [u8; 20], (L1Map<u64, [u64; 11]>, u64);
    CASE214: [u8; 20], (L1Map<u64, [u64; 13]>, u64);
}
