// MIT. Stand-in types for #115 0x2476ae0 (issue 11390, rust-core-p03): drop_in_place::<BTreeMap<K, V>> with a
// 1-byte key without drop (B-tree internal node 0xac8 bytes) and a 0xf0-byte value: Vec<u8> at +0, then a field
// whose drop is out of line (0x2437900 in #115). Types are layout equivalents; codegen-units = 2 (Cargo.toml).
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct W(pub [u64; 27]);
impl Drop for W {
    #[inline(never)]
    fn drop(&mut self) { (black_box(sink as fn(*mut u8)))(self as *mut Self as *mut u8); }
}
#[repr(C)]
pub struct V { pub name: Vec<u8>, pub w: W }
const _: () = assert!(std::mem::size_of::<V>() == 0xf0);
#[inline(never)]
pub fn sink(p: *mut u8) { black_box(p); }
#[inline(never)]
pub fn keep<X: ?Sized>(f: unsafe fn(*mut X)) { black_box(f); }
fn main() {
    keep(std::ptr::drop_in_place::<BTreeMap<u8, V>>);
}
