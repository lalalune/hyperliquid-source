//! Weight for chosen codegen units: rustc puts a method into the unit of its self type and merges the smallest units first.
//! A build device, not recovered code.
use super::*;
pub trait Weight { fn weigh(&self, x: u64) -> u64; }
macro_rules! some { ($x:ident $($n:literal)*) => { $( $x = black_box($x.wrapping_add($n)); )* } }
macro_rules! many { ($x:ident) => { some!($x 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50); } }
macro_rules! ten { ($x:ident) => { many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); } }
macro_rules! weight { ($t:ty) => { impl Weight for $t { fn weigh(&self, mut x: u64) -> u64 { ten!(x); ten!(x); ten!(x); #[cfg(heavy)] { ten!(x); ten!(x); ten!(x); ten!(x); ten!(x); ten!(x); } x } } } }
#[cfg(w0)] weight!(crossbeam_deque::Worker<u8>);
#[cfg(w1)] weight!(LinkedList<u8>);
#[cfg(w2)] weight!(rayon::vec::IntoIter<u8>);
#[cfg(w3)] weight!(Vec<u8>);
#[cfg(w4)] weight!(rayon::slice::Iter<'static, u8>);
#[cfg(w5)] weight!(rayon::iter::FilterMap<rayon::vec::IntoIter<u8>, fn(u8) -> Option<u8>>);
#[cfg(w6)] weight!(indexmap::map::rayon::ParIter<'static, u8, u8>);
#[cfg(w7)] weight!(State);
pub fn keep() {
    #[cfg(w0)] black_box(<crossbeam_deque::Worker<u8> as Weight>::weigh as *const ());
    #[cfg(w1)] black_box(<LinkedList<u8> as Weight>::weigh as *const ());
    #[cfg(w2)] black_box(<rayon::vec::IntoIter<u8> as Weight>::weigh as *const ());
    #[cfg(w3)] black_box(<Vec<u8> as Weight>::weigh as *const ());
    #[cfg(w4)] black_box(<rayon::slice::Iter<'static, u8> as Weight>::weigh as *const ());
    #[cfg(w5)] black_box(<rayon::iter::FilterMap<rayon::vec::IntoIter<u8>, fn(u8) -> Option<u8>> as Weight>::weigh as *const ());
    #[cfg(w6)] black_box(<indexmap::map::rayon::ParIter<'static, u8, u8> as Weight>::weigh as *const ());
    #[cfg(w7)] black_box(<State as Weight>::weigh as *const ());
}
