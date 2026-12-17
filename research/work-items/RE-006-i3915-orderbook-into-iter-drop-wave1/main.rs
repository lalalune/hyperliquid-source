//! Clean-room safe Rust reconstruction of previously unmatched first-party
//! node #115 `orderbook` (#3915) FDE:
//! - `0x59ce0c0..0x59ce16b` (171 B): `core::ptr::drop_in_place::<alloc::vec::IntoIter<ObElem232>>`
//!
//! Independently authored with `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct ObElem232 {
    pub head: [u64; 7],
    pub v8: Vec<u64>,
    pub mid: [u64; 2],
    pub v32: Option<Vec<[u8; 32]>>,
    pub tail: [u64; 14],
}

pub fn box_into_iter_ob232(v: std::vec::IntoIter<ObElem232>) -> Box<dyn core::any::Any> {
    Box::new(v)
}

fn main() {
    black_box(box_into_iter_ob232 as fn(std::vec::IntoIter<ObElem232>) -> Box<dyn core::any::Any>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ob_elem232_layout_and_into_iter_drop() {
        assert_eq!(core::mem::size_of::<ObElem232>(), 0xe8);
        let empty = box_into_iter_ob232(Vec::new().into_iter());
        assert_eq!(empty.downcast_ref::<std::vec::IntoIter<ObElem232>>().unwrap().len(), 0);
        let items = vec![
            ObElem232 {
                head: [0; 7],
                v8: vec![1, 2, 3],
                mid: [0; 2],
                v32: Some(vec![[0x55; 32]; 2]),
                tail: [0; 14],
            },
            ObElem232 {
                head: [0; 7],
                v8: Vec::new(),
                mid: [0; 2],
                v32: None,
                tail: [0; 14],
            },
        ];
        let mut it = items.into_iter();
        let first = it.next().unwrap();
        assert_eq!(first.v8, vec![1, 2, 3]);
        drop(box_into_iter_ob232(it));
    }
}
