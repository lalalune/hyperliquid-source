//! What the function needs of the exchange state. The node has two state layouts; only the place of the spot books differs here.
use std::num::NonZeroI32;

/// 20-byte account address.
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
/// Block time: a non-zero date and two words, as in chrono's NaiveDateTime.
#[derive(Clone, Copy)]
pub struct Time { pub date: NonZeroI32, pub secs: u32, pub frac: u32 }
pub struct SpotMeta { pub tokens: Vec<u64> }
#[repr(C)]
pub struct Book { _p: [u64; 0x24] }
const _: [(); 0x120] = [(); std::mem::size_of::<Book>()];
pub struct Books(pub Vec<Book>);
impl Books {
    pub fn get(&self, asset: usize) -> &Book { &self.0[asset] }
}
pub trait State {
    fn time(&self) -> Time;
    fn spot_meta(&self) -> &SpotMeta;
    fn books(&self) -> &Books;
}
macro_rules! state {
    ($name:ident, $books:expr) => {
        #[repr(C)]
        pub struct $name {
            _p0: [u8; 0x60],
            time: Time,
            _p1: [u8; 0x90 - 0x6c],
            spot_meta: SpotMeta,
            _p2: [u8; $books - 0xa8],
            books: Books,
        }
        impl State for $name {
            fn time(&self) -> Time { self.time }
            fn spot_meta(&self) -> &SpotMeta { &self.spot_meta }
            fn books(&self) -> &Books { &self.books }
        }
    };
}
state!(LongState, 0x4648);
state!(ShortState, 0x3ad8);
