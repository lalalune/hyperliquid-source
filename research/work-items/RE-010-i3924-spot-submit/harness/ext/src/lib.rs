use std::hint::black_box;
#[repr(u16)]
pub enum Error {
    Small = 0,
    Invalid(([u8; 20], [u8; 20])) = 0xe9,
    UnknownToken(String) = 0x107,
    Halted = 0x108,
    NoToken = 0x10a,
    Long(std::mem::MaybeUninit<*const String>) = 0x158,
    Text(String) = 0x160,
    Large([u128; 6]) = 417,
}
pub struct Registry { pub words: [u64; 3] }
#[inline(never)]
pub fn index_of(name: &str, reg: &Registry) -> Option<usize> {
    let n = black_box(name.len()) as u64 + reg.words[0];
    if n == 3 { None } else { Some(n as usize) }
}
#[derive(Clone, Copy)]
pub struct Dec(pub [u32; 4]);
#[inline(never)]
pub fn parse(s: &str) -> Result<Dec, Error> {
    match black_box(s.len()) { 0 => Err(Error::Text(s.to_owned())), 1 => Err(Error::NoToken), n => Ok(Dec([n as u32; 4])) }
}
#[inline(never)]
pub fn to_wei(d: &Dec, round: bool, decimals: u8) -> Result<u64, Error> {
    match black_box(d.0[0]) { 0 => Err(Error::Large([decimals as u128; 6])), n => Ok(n as u64 + round as u64) }
}
