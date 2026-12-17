//! Layouts and helpers shared by both roots. Offsets and sizes are read from the code; names are chosen here.
use std::collections::BTreeMap;

pub type User = [u8; 20];
pub type Check = Result<(), Error>;
pub type Reply = Result<Resp, Error>;

/// 112 bytes. The owned variants keep the drop glue a call.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    TooMany = 0x158,
    Linked(String) = 0x16f,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Rows(Vec<Check>) = 0,
    Wide([u128; 7]) = 1,
    Done = 0xe,
}

/// rustc merges codegen units below a minimum size. This function is never called; it only makes
/// a module large enough to keep its own unit, as in a large crate.
macro_rules! unit {
    () => {
        #[inline(never)]
        pub fn unit() {
            unit!(@ 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19);
        }
    };
    (@ $($x:literal)*) => { $( unit!(# $x 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19
        20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39); )* };
    (# $x:literal $($y:literal)*) => { $( std::hint::black_box($x * 100 + $y); )* };
}
pub(crate) use unit;
