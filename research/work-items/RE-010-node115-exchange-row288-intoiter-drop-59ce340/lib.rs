// SPDX-License-Identifier: MIT
use std::cell::UnsafeCell;

// Layout model of the 0x288-byte element, after the A185 model of RE-001-node115-foundation-drop-layouts
// (probe/node.rs). UnsafeCell hides the niche of Option<Vec<[u8; 32]>> so rustc keeps the Hd half first.
// Field names, row contents and the meaning of the types are unknown; only the drop-relevant layout is modelled.
// Modules b and c are build devices: two more users of the element drop, without which the 2-unit build
// inlines an unmerged copy of the element glue (see README).
pub type B32 = [u8; 32];
#[derive(Clone, Copy)]
#[repr(u32)]
pub enum T2 {
    A,
    B,
}
type OV = UnsafeCell<Option<Vec<B32>>>;
#[repr(C)]
pub struct At<const P: usize, T, const Q: usize>([u64; P], T, [u64; Q]);
#[repr(C)]
pub struct In<const Q: usize>(T2, [u64; 4], OV, [u64; Q]);
#[repr(C)]
pub struct Hd<const P: usize, const Q: usize>(T2, [u64; P], Option<In<Q>>);
pub struct Sd<const P: usize, const Q: usize, const R: usize> {
    v: At<0, OV, R>,
    o: Hd<P, Q>,
}
#[repr(C)]
pub struct A185(Sd<6, 9, 10>, Sd<6, 9, 10>);
pub struct Row(A185, [u64; 7]);
const _: () = assert!(std::mem::size_of::<Row>() == 0x288);

pub mod a {
    #[inline(never)]
    pub fn consume(it: std::vec::IntoIter<super::Row>) {
        drop(std::hint::black_box(it));
    }
}
pub mod b {
    #[inline(never)]
    pub fn consume(v: Vec<super::Row>) -> usize {
        let mut n = 0;
        for r in v { n += std::hint::black_box(&r).1[0] as usize; if n > 7 { break; } }
        n
    }
}
pub mod c {
    #[inline(never)]
    pub fn consume(v: Vec<super::Row>) -> usize {
        let mut n = 0;
        for r in v { n += std::hint::black_box(&r).1[1] as usize; if n > 9 { break; } }
        n
    }
}
