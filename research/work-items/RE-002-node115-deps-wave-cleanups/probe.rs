#![forbid(unsafe_code)]
use std::{hint::black_box, ptr::drop_in_place};

#[cfg(allocator_probe)]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[repr(C)]
struct Pair<const P: usize, const N: usize>([u64; P], String, [u64; N], String);

fn keep<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut T));
}

fn offsets<const N: usize>() {
    keep::<Vec<[u64; N]>>();
    keep::<Vec<[u8; N]>>();
    keep::<([u64; N], String)>();
    keep::<Option<Vec<[u64; N]>>>();
    keep::<Option<Vec<[u8; N]>>>();
    keep::<Box<[u64; N]>>();
    keep::<Pair<0, N>>();
    keep::<Pair<1, N>>();
    keep::<Pair<N, 0>>();
    keep::<Pair<N, 1>>();
    keep::<Pair<N, 2>>();
    keep::<Pair<N, 3>>();
    keep::<Pair<N, 4>>();
}

fn main() {
    keep::<(String, String)>();
    keep::<(String, String, String)>();
    keep::<Option<String>>();
    macro_rules! cases {
        ($($n:literal),*) => { $(offsets::<$n>();)* };
    }
    cases!(
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
        49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 72, 80, 88, 96, 104, 112,
        120, 128
    );
}

#[test]
fn string_offsets_and_independent_capacities() {
    use std::mem::{offset_of, size_of};
    type Layout = Pair<1, 2>;
    assert_eq!(size_of::<String>(), 24);
    assert_eq!(offset_of!(Layout, 1), 8);
    assert_eq!(offset_of!(Layout, 3), 48);
    for a in [0, 7] {
        for b in [0, 13] {
            let pair = Pair(
                [0],
                String::with_capacity(a),
                [0; 2],
                String::with_capacity(b),
            );
            assert_eq!((pair.1.capacity(), pair.3.capacity()), (a, b));
            drop(black_box(pair));
        }
    }
}

#[test]
fn optional_storage() {
    type Payload = Vec<[u8; 21]>;
    assert_eq!(std::mem::size_of::<Option<Payload>>(), 24);
    for payload in [None, Some(Payload::new()), Some(vec![[3; 21]; 2])] {
        drop(black_box(payload));
    }
}
