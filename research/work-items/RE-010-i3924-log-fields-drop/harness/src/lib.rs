//! RE-010 #3924: drop glue 0x51c16d0 (240 B) of node #115, a node-runtime struct of eight 0xc8-byte fields at
//! 0x0, 0xc8, ..., 0x578, each dropped by its own out-of-line glue (0x51c8640, 0x51b5da0, 0x51af470, 0x51af0f0,
//! 0x51af330, 0x51c8400, 0x51af230, 0x51b1ab0), the last one as a tail call, with an unwind chain that drops the
//! remaining fields. Layout representative: F0..F7 only reproduce the size, the order and an unwinding,
//! out-of-line drop of each field; the node's field types (optional log buffers) are not rebuilt here.
//! sink is an external function so that each field drop may unwind (the link ignores unresolved symbols); the
//! distinct field numbers keep rustc from merging the eight identical drop bodies into one symbol.
//! All names are ours. MIT.
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
unsafe extern "Rust" { fn sink(p: *mut u64, field: u32); }
macro_rules! field { ($($n:ident = $k:expr),*) => { $( pub struct $n(pub [u64; 25]); impl Drop for $n { #[inline(never)] fn drop(&mut self) { unsafe { sink(self.0.as_mut_ptr(), $k) } } } )* } }
field!(F0 = 0, F1 = 1, F2 = 2, F3 = 3, F4 = 4, F5 = 5, F6 = 6, F7 = 7);
pub struct Logs { pub a: F0, pub b: F1, pub c: F2, pub d: F3, pub e: F4, pub f: F5, pub g: F6, pub h: F7 }
#[unsafe(no_mangle)] pub unsafe fn drop_logs(p: *mut Logs) { unsafe { core::ptr::drop_in_place(p) } }
#[unsafe(no_mangle)] pub unsafe fn drop_logs2(p: *mut Logs) { unsafe { core::ptr::drop_in_place(p) } }
