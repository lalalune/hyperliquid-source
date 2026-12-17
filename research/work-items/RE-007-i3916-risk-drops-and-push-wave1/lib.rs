//! Clean-room safe Rust reconstruction of 4 previously unmatched first-party
//! node #115 `risk` (#3916) FDEs:
//! - `0x3d16b20..0x3d16b84` (100 B): `Vec<(String, u64)>::push`
//! - `0x22ff590..0x22ff5f5` (101 B): `core::ptr::drop_in_place::<Vec<Item632>>` (CGU 1)
//! - `0x2777f20..0x2777f85` (101 B): `core::ptr::drop_in_place::<Vec<Item632>>` (CGU 2)
//! - `0x5b10160..0x5b101c5` (101 B): `core::ptr::drop_in_place::<Vec<Item632>>` (CGU 3)
//!
//! Independently authored with `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]
#![allow(dead_code)]

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct StrPair {
    pub label: String,
    pub value: u64,
}

#[inline(never)]
pub fn push_str_pair(v: &mut Vec<StrPair>, item: StrPair) {
    v.push(item);
}

pub enum InnerKind {
    A {
        pad: [u64; 4],
        v: Option<Vec<[u8; 32]>>,
        tail: [u64; 9],
    },
    B {
        pad: [u64; 4],
        v: Option<Vec<[u8; 32]>>,
        tail: [u64; 9],
    },
    C,
}

#[repr(C)]
pub struct Half288 {
    pub head: [u64; 6],
    pub kind: InnerKind,
    pub tail_vec: Option<Vec<[u8; 32]>>,
    pub rest: [u64; 10],
}

#[repr(C)]
pub struct Item632 {
    pub a: Half288,
    pub b: Half288,
    pub extra: [u64; 7],
}

pub fn box_item632(x: Item632) -> Box<dyn core::any::Any> {
    Box::new(x)
}

pub fn box_vec_item632(v: Vec<Item632>) -> Box<dyn core::any::Any> {
    Box::new(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item632_layout_and_vec_drop() {
        assert_eq!(core::mem::size_of::<Item632>(), 0x278);
        assert_eq!(core::mem::size_of::<StrPair>(), 32);
        let empty = box_vec_item632(Vec::new());
        assert!(empty.downcast_ref::<Vec<Item632>>().unwrap().is_empty());
        let item = Item632 {
            a: Half288 {
                head: [0; 6],
                kind: InnerKind::C,
                tail_vec: Some(vec![[0x11; 32]]),
                rest: [0; 10],
            },
            b: Half288 {
                head: [0; 6],
                kind: InnerKind::A {
                    pad: [0; 4],
                    v: Some(vec![[0x22; 32]; 2]),
                    tail: [0; 9],
                },
                tail_vec: None,
                rest: [0; 10],
            },
            extra: [0; 7],
        };
        let boxed = box_vec_item632(vec![item]);
        assert_eq!(boxed.downcast_ref::<Vec<Item632>>().unwrap().len(), 1);
        drop(boxed);
    }

    #[test]
    fn push_str_pair_grows_and_preserves_order() {
        let mut v = Vec::new();
        for i in 0..8u64 {
            push_str_pair(
                &mut v,
                StrPair {
                    label: format!("tier-{i}"),
                    value: i * 10,
                },
            );
        }
        assert_eq!(v.len(), 8);
        assert_eq!(v[0].label, "tier-0");
        assert_eq!(v[7].value, 70);
    }
}
