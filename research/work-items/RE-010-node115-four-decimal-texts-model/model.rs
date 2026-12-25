//! Model of node #115 0x4493270 (1,699 bytes): four decimal texts converted to four u64 amounts.
//! Stand-ins: parse is the GOT callee 0x43099f0 (decimal text with f64 fallback), scale is the
//! direct callee 0x42151f0 (multiply by 1e14, require an integer, return Option<u64>). The Error
//! enum is a layout stand-in (16-bit tag, 112 bytes, Ok tag 0x1a2, drop glue out of line), not the
//! recovered type. Field names are guesses. Build: see compare.py.
#![allow(dead_code, improper_ctypes)]
use std::collections::BTreeMap;
use std::hint::black_box as b;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Decimal { flags: u32, hi: u32, lo: u32, mid: u32 }

#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Nested(Vec<Vec<String>>) = 4,
    Map2(BTreeMap<String, Vec<String>>) = 5,
    Dyn(Box<dyn std::any::Any>) = 6,
    Opt(Option<String>, Vec<u64>) = 7,
    Guarded(Guard) = 8,
    Overflow = 0xac,
    Text = 0xb0,
    Kind(u8) = 0xf1,
    Long(*const String) = 0x158,
    Last = 0x1a1,
}

pub struct Guard(Vec<u8>);
impl Drop for Guard { fn drop(&mut self) { self.0.clear(); b(&mut self.0); } }

pub struct Texts { a: String, b: String, c: String, d: String }
pub struct Amounts { a: u64, b: u64, c: u64, d: u64 }

unsafe extern "Rust" {
    fn parse(text: &str) -> Result<Decimal, Error>;
}

const _: () = {
    assert!(size_of::<Error>() == 112);
};

#[inline(never)]
fn scale(d: Decimal) -> Option<u64> {
    let d = *b(&d);
    if d.flags != 0 { None } else { Some(b(((d.mid as u64) << 32) | d.lo as u64)) }
}

const NOT_INTEGER: Error = Error::Kind(0xc);

fn short(text: &String) -> Result<(), Error> {
    if text.len() <= 100 { Ok(()) } else { Err(Error::Long(text)) }
}

macro_rules! amount { ($t:expr) => {{
    short($t)?;
    let d = unsafe { parse($t) }?;
    scale(d).ok_or(NOT_INTEGER)?
}} }

pub fn convert(v: Texts) -> Result<Amounts, Error> {
    let Texts { a, b, c, d } = v;
    let (a, b, c, d) = (amount!(&a), amount!(&b), amount!(&c), amount!(&d));
    if d > 100_000_000_000_000 {
        return Err(Error::Kind(0xc));
    }
    if a > c || c > b {
        return Err(Error::Kind(0xc));
    }
    Ok(Amounts { a, b, c, d })
}

pub fn sink1(e: Error) { drop(b(e)); }
pub fn sink2(e: Error) { drop(b(e)); }
pub fn sink3(e: Result<u64, Error>) { drop(b(e)); }

fn main() {
    b(convert as *const ());
    b(sink1 as *const ()); b(sink2 as *const ()); b(sink3 as *const ());
}
