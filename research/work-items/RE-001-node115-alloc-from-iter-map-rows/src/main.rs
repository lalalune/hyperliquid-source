//! Layout-equivalent probe for Vec::<U>::from_iter(Map<.., F>) over vec::IntoIter<T> (project-authored, MIT).
//! T is 0x48 bytes. U is 0x70 bytes / align 16 (build) or 0xa8 bytes / align 8 (build8); both have drop glue
//! that may unwind (D::drop), so the partial-Vec drop in from_iter is an invoke with a panic_in_cleanup pad.
//! build0 maps an Enumerate adapter with a 5-word closure; build8 maps the IntoIter with a 6-word closure.
//! build2 maps vec::IntoIter<T2> (T2 0x148 bytes, has drop glue) into U2 (0x168 bytes) with a 1-word closure.
//! These are stand-ins: the node element, output and closure types are not identified.
#![allow(dead_code)]
use core::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy)]
pub struct T(pub [u64; 9]);
pub struct D(pub u64);
impl Drop for D {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 7 {
            panic!("probe");
        }
    }
}
pub struct U(pub u128, pub String, pub D, pub [u64; 8]);
pub struct U8(pub String, pub D, pub [u64; 17]);
pub struct T2(pub String, pub [u64; 38]);
pub struct U2(pub String, pub D, pub [u64; 41]);
pub struct Cap(pub u64, pub u64, pub u64, pub u64, pub u64);
pub struct Cap6(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
#[inline(never)]
fn build(v: Vec<T>, c: Cap) -> Vec<U> {
    v.into_iter()
        .enumerate()
        .map(move |(i, t)| U(t.0[0] as u128 + c.0 as u128 + i as u128, String::new(), D(c.1), [t.0[1] ^ c.1, t.0[2] ^ c.2, c.3, c.4, 0, 0, 0, 0]))
        .collect()
}
#[inline(never)]
fn build8(v: Vec<T>, c: Cap6) -> Vec<U8> {
    v.into_iter()
        .map(move |t| U8(String::new(), D(c.1), [t.0[1] ^ c.1 ^ c.5, t.0[2] ^ c.2, c.3, c.4, c.0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        .collect()
}
#[inline(never)]
fn build2(v: Vec<T2>, c: u64) -> Vec<U2> {
    v.into_iter().map(move |t| { let mut a = [0u64; 41]; for k in 0..38 { a[k] = t.1[k].rotate_left(k as u32) ^ c; } a[40] = t.0.len() as u64; U2(t.0, D(c), a) }).collect()
}
fn main() {
    black_box(build2(black_box(Vec::new()), 9));
    black_box(build8(black_box(Vec::new()), Cap6(1, 2, 3, 4, 5, 6)));
    black_box(build(black_box(Vec::new()), Cap(1, 2, 3, 4, 5)));
}
