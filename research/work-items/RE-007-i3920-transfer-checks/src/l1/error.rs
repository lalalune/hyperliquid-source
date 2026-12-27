//! Error of 0x70 bytes, aligned to 16, with a 16-bit tag; 0x1a2 is the first free tag.
use std::any::Any;

#[repr(u16)]
pub enum Error {
    Wide([u128; 6]) = 0,
    Text(String) = 1,
    List(Vec<String>) = 2,
    Dyn(Box<dyn Any + Send>) = 3,
    Pair { a: String, b: String } = 25,
    Rows(Vec<Vec<u64>>) = 28,
    Boxed(Box<(String, Vec<String>)>) = 27,
    Active = 0x15,
    Short = 0x34,
    Overflow = 0x6d,
    BadScale = 0xb6,
    TooLarge = 0x106,
    NoToken = 0x10a,
    NoAmount = 0x154,
    NoDex = 0x156,
    Other(String) = 0x17d,
    Last = 0x1a1,
}

impl std::fmt::Debug for Error {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("error")
    }
}
