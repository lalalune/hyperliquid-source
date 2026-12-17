#![forbid(unsafe_code)]
use std::{collections::BTreeMap, hint::black_box};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Ord, PartialOrd, Eq, PartialEq)]
#[repr(C)]
struct First<T>(T, u64);
#[derive(Ord, PartialOrd, Eq, PartialEq)]
#[repr(C)]
struct Last<T>(u64, T);
#[derive(Ord, PartialOrd, Eq, PartialEq)]
#[repr(align(16))]
struct Wide<const N: usize>([u8; N]);

#[derive(Ord, PartialOrd, Eq, PartialEq)]
// Only the caller ABI is measured. The synthetic destructor may unwind.
#[repr(C)]
struct Unwind<T>(T);
impl<T> Drop for Unwind<T> {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(true));
    }
}

macro_rules! remove {
    ($key:ty, $value:ty) => {
        black_box(BTreeMap::<$key, $value>::remove_entry::<$key> as *const ());
    };
}

fn main() {
    remove!(First<u8>, ());
    remove!(First<u8>, u64);
    remove!(First<u8>, Vec<u8>);
    remove!(First<u8>, Unwind<[u64; 3]>);
    remove!(First<u8>, [u64; 3]);
    remove!(Last<u8>, ());
    remove!(Last<u8>, u64);
    remove!(Last<u8>, Vec<u8>);
    remove!(Last<u8>, Unwind<[u64; 3]>);
    remove!(Last<u8>, [u64; 3]);
    remove!(First<bool>, ());
    remove!(First<bool>, u64);
    remove!(First<bool>, Vec<u8>);
    remove!(First<bool>, Unwind<[u64; 3]>);
    remove!(First<bool>, [u64; 3]);
    remove!(Last<bool>, ());
    remove!(Last<bool>, u64);
    remove!(Last<bool>, Vec<u8>);
    remove!(Last<bool>, Unwind<[u64; 3]>);
    remove!(Last<bool>, [u64; 3]);
    remove!(Last<u32>, ());
    remove!(Last<u32>, u64);
    remove!(Last<u32>, Vec<u8>);
    remove!(Last<u32>, Unwind<[u64; 3]>);
    remove!(Last<u32>, [u64; 3]);
    remove!([u8; 4], Last<u8>);
    remove!([u8; 4], Last<bool>);
    remove!([u8; 4], (u64, u8));
    remove!([u8; 4], (u64, bool));
    remove!([u16; 2], Last<u8>);
    remove!([u16; 2], Last<bool>);
    remove!([u16; 2], (u64, u8));
    remove!([u16; 2], (u64, bool));
    remove!(u32, Last<u8>);
    remove!(u32, Last<bool>);
    remove!(u32, (u64, u8));
    remove!(u32, (u64, bool));
    remove!(char, Last<u8>);
    remove!(char, Last<bool>);
    remove!(char, (u64, u8));
    remove!(char, (u64, bool));
    remove!(std::num::NonZeroU32, Last<u8>);
    remove!(std::num::NonZeroU32, Last<bool>);
    remove!(std::num::NonZeroU32, (u64, u8));
    remove!(std::num::NonZeroU32, (u64, bool));
    remove!(u8, Unwind<[u64; 3]>);
    remove!(u8, Vec<u8>);
    remove!(u8, [u64; 3]);
    remove!(bool, Unwind<[u64; 3]>);
    remove!(bool, Vec<u8>);
    remove!(bool, [u64; 3]);
    remove!(std::num::NonZeroU8, Unwind<[u64; 3]>);
    remove!(std::num::NonZeroU8, Vec<u8>);
    remove!(std::num::NonZeroU8, [u64; 3]);
    remove!(u64, [u64; 27]);
    remove!(u64, Unwind<[u64; 27]>);
    remove!(u64, [u64; 21]);
    remove!(u64, [u8; 21]);
    remove!(u64, [u64; 7]);
    remove!(u64, [u64; 11]);
    remove!(u64, Unwind<[u64; 11]>);
    remove!(u64, [u64; 2]);
    remove!(u64, Wide<16>);
    remove!(u64, Unwind<Wide<16>>);
    remove!([u8; 8], [u64; 27]);
    remove!([u8; 8], Unwind<[u64; 27]>);
    remove!([u8; 8], [u64; 21]);
    remove!([u8; 8], [u8; 21]);
    remove!([u8; 8], [u64; 7]);
    remove!([u8; 8], [u64; 11]);
    remove!([u8; 8], Unwind<[u64; 11]>);
    remove!([u8; 8], [u64; 2]);
    remove!([u8; 8], Wide<16>);
    remove!([u8; 8], Unwind<Wide<16>>);
    remove!([u8; 20], [u64; 11]);
    remove!([u8; 20], Unwind<[u64; 11]>);
    remove!([u8; 20], [u64; 3]);
    remove!([u8; 20], Unwind<[u64; 3]>);
    remove!([u8; 20], [u64; 4]);
    remove!([u8; 20], Unwind<[u64; 4]>);
    remove!([u8; 20], [u64; 5]);
    remove!([u8; 20], Unwind<[u64; 5]>);
    remove!([u32; 5], [u64; 11]);
    remove!([u32; 5], Unwind<[u64; 11]>);
    remove!([u32; 5], [u64; 3]);
    remove!([u32; 5], Unwind<[u64; 3]>);
    remove!([u32; 5], [u64; 4]);
    remove!([u32; 5], Unwind<[u64; 4]>);
    remove!([u32; 5], [u64; 5]);
    remove!([u32; 5], Unwind<[u64; 5]>);
    remove!([u64; 3], [u64; 31]);
    remove!([u64; 3], Unwind<[u64; 31]>);
    remove!([u64; 22], [u64; 16]);
    remove!([u64; 22], Unwind<[u64; 16]>);
    remove!(Unwind<[u64; 22]>, [u64; 16]);
    remove!([u8; 32], [u64; 47]);
    remove!([u8; 32], Unwind<[u64; 47]>);
    remove!([u8; 32], [u64; 9]);
    remove!([u8; 32], Unwind<[u64; 9]>);
    remove!([u8; 32], [u64; 11]);
    remove!([u8; 32], Unwind<[u64; 11]>);
    remove!([u8; 32], [u64; 16]);
    remove!([u8; 32], Unwind<[u64; 16]>);
    remove!([u64; 4], [u64; 47]);
    remove!([u64; 4], Unwind<[u64; 47]>);
    remove!([u64; 4], [u64; 9]);
    remove!([u64; 4], Unwind<[u64; 9]>);
    remove!([u64; 4], [u64; 11]);
    remove!([u64; 4], Unwind<[u64; 11]>);
    remove!([u64; 4], [u64; 16]);
    remove!([u64; 4], Unwind<[u64; 16]>);
    remove!(Wide<32>, [u64; 47]);
    remove!(Wide<32>, Unwind<[u64; 47]>);
    remove!(Wide<32>, [u64; 9]);
    remove!(Wide<32>, Unwind<[u64; 9]>);
    remove!(Wide<32>, [u64; 11]);
    remove!(Wide<32>, Unwind<[u64; 11]>);
    remove!(Wide<32>, [u64; 16]);
    remove!(Wide<32>, Unwind<[u64; 16]>);
    remove!([u64; 8], [u64; 9]);
    remove!([u64; 8], Unwind<[u64; 9]>);
    remove!([u64; 8], [u64; 5]);
    remove!([u64; 8], Unwind<[u64; 5]>);
    remove!(Wide<64>, [u64; 9]);
    remove!(Wide<64>, Unwind<[u64; 9]>);
    remove!(Wide<64>, [u64; 5]);
    remove!(Wide<64>, Unwind<[u64; 5]>);
    remove!([u64; 8], ());
    remove!([u64; 4], [u64; 8]);
    remove!(u64, ());
    remove!(u64, u64);
    remove!([u32; 5], [u32; 3]);
    remove!([u64; 34], ());
    remove!(Unwind<[u64; 34]>, ());
    remove!(Vec<u8>, [u8; 20]);
    remove!(Vec<u8>, [u32; 5]);
    remove!(String, [u8; 20]);
    remove!(String, [u32; 5]);
    remove!([u8; 8], [u32; 3]);
    remove!([u8; 8], [u64; 3]);
    remove!([u8; 8], [u64; 9]);
    remove!([u8; 8], [u64; 8]);
    remove!([u8; 8], [u64; 4]);
    remove!(u64, [u32; 3]);
    remove!(u64, [u64; 3]);
    remove!(u64, [u64; 9]);
    remove!(u64, [u64; 8]);
    remove!(u64, [u64; 4]);
    remove!([u64; 4], ());
    remove!([u8; 20], ());
    remove!([u16; 10], ());
    remove!([u32; 5], ());
    remove!(u64, (u64, u64));
    remove!(u64, (usize, usize));
    remove!(u64, [u128; 1]);
    remove!([u8; 8], (u64, u64));
    remove!([u8; 8], (usize, usize));
    remove!([u8; 8], [u128; 1]);
    remove!([u64; 2], u64);
    remove!(u128, u64);
}
