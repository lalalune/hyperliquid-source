#![forbid(unsafe_code)]
use std::{collections::BTreeMap, hint::black_box};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Model an opaque destructor which may unwind. Only its call site
// can contribute to a caller match. Never use its implementation as evidence.
#[repr(C)]
#[derive(Ord, PartialOrd, Eq, PartialEq)]
struct Unwind<const N: usize>([u64; N]);
impl<const N: usize> Drop for Unwind<N> {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.0[0]) != u64::MAX);
    }
}
fn visit<K: Ord, V>(tree: &mut BTreeMap<K, V>) {
    tree.retain(|_, _| black_box(true));
    black_box(tree.pop_first());
    black_box(tree.pop_last());
    black_box(tree.extract_if(.., |_, _| black_box(true)).next());
}

macro_rules! remove {
    ($k:ty, $v:ty) => {
        black_box(BTreeMap::<$k, $v>::remove_entry::<$k> as *const ());
    };
}
macro_rules! shared {
    ($k:ty, $v:ty) => {
        remove!($k, $v);
        black_box(visit::<$k, $v> as *const ());
    };
}

fn main() {
    shared!([u8; 20], ());
    shared!([u32; 5], ());
    shared!([u8; 8], [u32; 3]);
    shared!([u32; 2], [u32; 3]);
    shared!(u64, [u32; 3]);
    shared!([u8; 20], [u32; 3]);
    shared!([u32; 5], [u32; 3]);
    shared!([u8; 8], [u64; 3]);
    shared!([u32; 2], [u64; 3]);
    shared!(u64, [u64; 3]);
    shared!([u8; 8], [u64; 8]);
    shared!([u32; 2], [u64; 8]);
    shared!(u64, [u64; 8]);
    shared!([u8; 20], [u64; 4]);
    shared!([u32; 5], [u64; 4]);
    shared!([u8; 20], [u64; 3]);
    shared!([u32; 5], [u64; 3]);
    shared!([u8; 20], u32);
    shared!([u32; 5], u32);
    shared!(Unwind<4>, [u8; 376]);
    shared!([u8; 32], Unwind<47>);
    shared!(Unwind<4>, [u16; 188]);
    shared!([u16; 16], Unwind<47>);
    shared!(Unwind<4>, [u32; 94]);
    shared!([u32; 8], Unwind<47>);
    shared!(Unwind<4>, [u64; 47]);
    shared!([u64; 4], Unwind<47>);
    shared!([u128; 2], Unwind<47>);
    shared!(Unwind<4>, [u8; 88]);
    shared!([u8; 32], Unwind<11>);
    shared!(Unwind<4>, [u16; 44]);
    shared!([u16; 16], Unwind<11>);
    shared!(Unwind<4>, [u32; 22]);
    shared!([u32; 8], Unwind<11>);
    shared!(Unwind<4>, [u64; 11]);
    shared!([u64; 4], Unwind<11>);
    shared!([u128; 2], Unwind<11>);
    shared!([u8; 20], Unwind<11>);
    shared!([u16; 10], Unwind<11>);
    shared!([u32; 5], Unwind<11>);
    shared!(Unwind<4>, [u8; 72]);
    shared!([u8; 32], Unwind<9>);
    shared!(Unwind<4>, [u16; 36]);
    shared!([u16; 16], Unwind<9>);
    shared!(Unwind<4>, [u32; 18]);
    shared!([u32; 8], Unwind<9>);
    shared!(Unwind<4>, [u64; 9]);
    shared!([u64; 4], Unwind<9>);
    shared!([u128; 2], Unwind<9>);
    remove!(Unwind<1>, [u8; 128]);
    remove!([u8; 8], Unwind<16>);
    remove!(Unwind<1>, [u16; 64]);
    remove!([u16; 4], Unwind<16>);
    remove!(Unwind<1>, [u32; 32]);
    remove!([u32; 2], Unwind<16>);
    remove!(Unwind<1>, [u64; 16]);
    remove!(u64, Unwind<16>);
    remove!(Unwind<1>, [u128; 8]);
    remove!(Unwind<1>, [u8; 72]);
    remove!([u8; 8], Unwind<9>);
    remove!(Unwind<1>, [u16; 36]);
    remove!([u16; 4], Unwind<9>);
    remove!(Unwind<1>, [u32; 18]);
    remove!([u32; 2], Unwind<9>);
    remove!(Unwind<1>, [u64; 9]);
    remove!(u64, Unwind<9>);
    remove!(Unwind<1>, [u8; 48]);
    remove!([u8; 8], Unwind<6>);
    remove!(Unwind<1>, [u16; 24]);
    remove!([u16; 4], Unwind<6>);
    remove!(Unwind<1>, [u32; 12]);
    remove!([u32; 2], Unwind<6>);
    remove!(Unwind<1>, [u64; 6]);
    remove!(u64, Unwind<6>);
    remove!(Unwind<1>, [u128; 3]);
    remove!(Unwind<8>, ());
    remove!(Unwind<1>, [u8; 56]);
    remove!([u8; 8], Unwind<7>);
    remove!(Unwind<1>, [u16; 28]);
    remove!([u16; 4], Unwind<7>);
    remove!(Unwind<1>, [u32; 14]);
    remove!([u32; 2], Unwind<7>);
    remove!(Unwind<1>, [u64; 7]);
    remove!(u64, Unwind<7>);
    remove!(Unwind<1>, [u8; 168]);
    remove!([u8; 8], Unwind<21>);
    remove!(Unwind<1>, [u16; 84]);
    remove!([u16; 4], Unwind<21>);
    remove!(Unwind<1>, [u32; 42]);
    remove!([u32; 2], Unwind<21>);
    remove!(Unwind<1>, [u64; 21]);
    remove!(u64, Unwind<21>);
    remove!(Unwind<22>, [u8; 128]);
    remove!([u8; 176], Unwind<16>);
    remove!(Unwind<22>, [u16; 64]);
    remove!([u16; 88], Unwind<16>);
    remove!(Unwind<22>, [u32; 32]);
    remove!([u32; 44], Unwind<16>);
    remove!(Unwind<22>, [u64; 16]);
    remove!([u64; 22], Unwind<16>);
    remove!(Unwind<22>, [u128; 8]);
    remove!([u128; 11], Unwind<16>);
    remove!(Unwind<34>, ());
    remove!([u8; 8], [u8; 21]);
    remove!([u16; 4], [u8; 21]);
    remove!([u32; 2], [u8; 21]);
    remove!(u64, [u8; 21]);
}
