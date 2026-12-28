//! Exercise the integrated iterator with 32, 40 and 48-byte rows and two key widths.
use node115_base::l1_map::Iter;
use std::hint::black_box;

fn main() {
    black_box(<Iter<'static, u64, [u8; 32]> as DoubleEndedIterator>::next_back as fn(_) -> _);
    black_box(<Iter<'static, u64, [u8; 24]> as DoubleEndedIterator>::next_back as fn(_) -> _);
    black_box(<Iter<'static, [u64; 2], [u8; 24]> as DoubleEndedIterator>::next_back as fn(_) -> _);
    black_box(<Iter<'static, u64, [u8; 40]> as DoubleEndedIterator>::next_back as fn(_) -> _);
}
