// SPDX-License-Identifier: MIT
// Stand-in error crate: Error (u16 tag, 112 bytes) and a non-leaf From conversion that rustc does not inline
// across crates before LTO (one arm calls an external function).
extern "Rust" { fn describe(x: u64) -> u64; }

#[repr(u16)]
pub enum Error {
    Payload([u128; 6]) = 0,
    UnknownDex = 342,
    TooLong([std::mem::MaybeUninit<u8>; 22], usize) = 344,
    TableNotFound(u32) = 362,
    E1(u32) = 363, E8(u64) = 370, E2(u64) = 364, E3 = 365, E4(u32, u32) = 366, E5(u64) = 367, E6(u32) = 368, E7 = 369,
    Last = 417,
}

pub enum Sub { H(u64), NotFound(u32), A(u64), B, C(u32, u32), D(u64), E(u32), F, G(u32) }
impl From<Sub> for Error {
    fn from(e: Sub) -> Error {
        match e {
            Sub::H(x) => Error::E8(unsafe { describe(x) }),
            Sub::NotFound(id) => Error::TableNotFound(id),
            Sub::A(x) => Error::E2(x),
            Sub::B => Error::E3,
            Sub::C(a, b) => Error::E4(a, b),
            Sub::D(x) => Error::E5(x),
            Sub::E(x) => Error::E6(x),
            Sub::F => Error::E7,
            Sub::G(x) => Error::E1(x),
        }
    }
}
