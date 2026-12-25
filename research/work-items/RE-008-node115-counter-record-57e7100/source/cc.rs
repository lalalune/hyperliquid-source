use std::fmt;
use std::hint::black_box;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Counter { A, B, C, D, E, F, G, H, I }
impl fmt::Display for Counter {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str(black_box("x")) }
}
