//! Drop glue of the struct holding one round's executed entries and two 0x68-byte row vectors.
include!("alloc.rs");
use std::ptr::drop_in_place as glue;

unsafe extern "Rust" {
    fn opaque(p: *mut u64);
}
/// Opaque value whose out-of-line drop may unwind. `N` keeps the types apart.
#[repr(C)]
pub struct Opaque<const WORDS: usize, const N: usize>([u64; WORDS]);
impl<const WORDS: usize, const N: usize> Drop for Opaque<WORDS, N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { opaque(self.0.as_mut_ptr().wrapping_add(N)) }
    }
}
/// Outcome of the first `apply_block` copy: its out-of-line drop cannot unwind.
#[repr(C)]
pub struct Quiet([u64; 8]);
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn release_item(p: *mut Quiet) {
    unsafe { opaque(p as *mut u64) }
}
impl Drop for Quiet {
    fn drop(&mut self) {
        release_item(self)
    }
}

/// Outcome of the second copy, arms as in RE-001-node115-foundation-zip. Its drop is #115 0x5b232a0.
#[allow(dead_code)]
pub enum Detail { A([u8; 40]), B, C, D, E(String) }
#[allow(dead_code)]
pub enum Row {
    A(Vec<Detail>), B(Vec<Option<String>>), C([u8; 56]), D(Vec<u64>), E(Option<String>), F(Option<String>),
    G, H, I, J, K, L, M(Vec<String>), N, O,
}

#[repr(C)]
pub struct Executed<T> {
    head: Opaque<30, 1>,
    outcome: T,
}
/// The second copy drops its rows from offset 8, the first from offset 0.
#[repr(C)]
pub struct At8<T>(u64, T);
#[repr(C)]
pub struct Round<T, A, B> {
    executed: Vec<Executed<T>>,
    left: Vec<A>,
    right: Vec<B>,
}
const _: () = assert!(size_of::<Executed<Quiet>>() == 0x130 && size_of::<At8<Opaque<12, 4>>>() == 0x68);

fn main() {
    use std::hint::black_box as b;
    b(glue::<Round<Quiet, Opaque<13, 2>, Opaque<13, 3>>> as unsafe fn(_));
    b(glue::<Round<Result<Row, String>, At8<Opaque<12, 4>>, At8<Opaque<12, 5>>>> as unsafe fn(_));
}
