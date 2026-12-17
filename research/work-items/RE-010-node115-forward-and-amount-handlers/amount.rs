//! Handler that reads a decimal text for one perpetual asset and passes it on as `f64`.
#![allow(dead_code, improper_ctypes)]
mod types;
use std::hint::black_box as b;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The recording router passes a state with one field that is 0xb70 bytes longer.
const LONGER: usize = if cfg!(recording) { 0xb70 } else { 0 };
#[repr(C)]
pub struct State {
    p0: [u8; 0x90],
    pub meta: [u64; 8],
    p1: [u8; 0x6f0 + LONGER],
    pub universe: [u64; 8],
}
#[derive(Clone, Copy)]
pub enum Asset {
    Perp(u64),
    Spot(u64),
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Decimal([u32; 4]);
#[repr(C)]
pub struct Request {
    pub text: String,
    pub asset: u32,
}

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, meta) == 0x90 && at!(State, universe) == 0x7c0 + LONGER && at!(Request, asset) == 0x18);
};

unsafe extern "Rust" {
    fn resolve(asset: u32, universe: &[u64; 8], meta: &[u64; 8]) -> Result<Asset, Error>;
    fn parse(text: *const u8, len: usize) -> Result<Decimal, Error>;
    fn to_f64(d: &Decimal) -> Option<f64>;
}
/// Stand-in for a callee outside this comparison.
#[inline(never)]
pub fn inner(s: &mut State, mut caller: User, index: u64, amount: f64) -> Check {
    b((s, &mut caller, index, amount));
    b(Ok(()))
}

/// Helpers that LLVM inlines after ThinLTO import.
mod checks {
    use super::*;
    pub fn short<T: AsRef<str>>(t: T) -> Result<T, Error> {
        if t.as_ref().len() <= 100 { Ok(t) } else { Err(Error::Long) }
    }
    pub fn number(t: &str) -> Result<f64, Error> {
        let d = unsafe { parse(t.as_ptr(), t.len()) }?;
        unsafe { to_f64(&d) }.ok_or(Error::Number)
    }
    // Other users of the error's drop glue, so that it stays a call.
    #[inline(never)]
    pub fn release(v: Error) { drop(v) }
    #[inline(never)]
    pub fn release_all(v: Vec<Error>) { drop(v) }
    #[inline(never)]
    pub fn release_two(v: (Error, Error)) { drop(v) }
}

pub fn set_amount(v: &Request, caller: &User, s: &mut State) -> Reply {
    let index = match unsafe { resolve(v.asset, &s.universe, &s.meta) }? {
        Asset::Perp(i) => i,
        Asset::Spot(i) => return Err(Error::Spot(i)),
    };
    let text = checks::short(&v.text)?;
    let amount = checks::number(text)?;
    let result = inner(s, *caller, index, amount);
    if let Err(e) = result {
        return Err(e);
    }
    Ok(Resp::Done)
}

fn main() {
    b(set_amount as *const ());
    b((checks::release as *const (), checks::release_all as *const (), checks::release_two as *const ()));
}
