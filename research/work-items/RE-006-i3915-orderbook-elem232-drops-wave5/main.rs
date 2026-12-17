#![forbid(unsafe_code)]

use std::any::Any;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

/// Clean-room reconstruction of the 232-byte (`0xe8`) orderbook record dropped in
/// node #115 `.text` FDEs `0x2ddc1d0` (159 B), `0x51b2460` (159 B), and `0x28299f0` (176 B).
///
/// Layout established from drop glue:
/// - `+0x38`: `Vec<u64>` (8-byte elements, `shl rsi, 3`)
/// - `+0x60`: `Option<Vec<[u64; 4]>>` (32-byte elements, `shl rsi, 5`, niche `isize::MIN`)
#[repr(C)]
pub struct Elem232 {
    pub p0: [u64; 7],
    pub v1: Vec<u64>,
    pub p1: [u64; 2],
    pub ov2: Option<Vec<[u64; 4]>>,
    pub p2: [u64; 14],
}

#[inline(never)]
pub fn mk_vec_drop(x: Vec<Elem232>) -> Box<dyn Any> {
    Box::new(x)
}

#[inline(never)]
pub fn mk_into_iter_drop(x: std::vec::IntoIter<Elem232>) -> Box<dyn Any> {
    Box::new(x)
}

fn main() {
    black_box(mk_vec_drop as fn(Vec<Elem232>) -> Box<dyn Any>);
    black_box(mk_into_iter_drop as fn(std::vec::IntoIter<Elem232>) -> Box<dyn Any>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn elem232_layout_matches_node115_offsets() {
        assert_eq!(size_of::<Elem232>(), 0xe8);
        assert_eq!(offset_of!(Elem232, v1), 0x38);
        assert_eq!(offset_of!(Elem232, ov2), 0x60);
    }

    #[test]
    fn vec_and_into_iter_drop_both_empty_and_populated() {
        let populated = Elem232 {
            p0: [1; 7],
            v1: vec![10, 20, 30],
            p1: [2; 2],
            ov2: Some(vec![[3, 4, 5, 6]; 2]),
            p2: [7; 14],
        };
        let empty = Elem232 {
            p0: [0; 7],
            v1: Vec::new(),
            p1: [0; 2],
            ov2: None,
            p2: [0; 14],
        };
        drop(mk_vec_drop(vec![populated, empty]));
        let iter_vec = vec![Elem232 {
            p0: [0; 7],
            v1: vec![99],
            p1: [0; 2],
            ov2: Some(Vec::new()),
            p2: [0; 14],
        }];
        drop(mk_into_iter_drop(iter_vec.into_iter()));
    }
}
