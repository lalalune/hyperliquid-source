//! RE-002 #11389 p12 (project-authored, MIT): anyhow 1.0.86 errors from http::Error, compared with node #115
//! Error::construct::<http::Error> 0x2a02530 and From<http::Error> 0x2a02740. The seven other conversions are the
//! company of RE-002-i11389-anyhow-backtrace-drop (several ErrorImpl instantiations in two codegen units).
//! Static analysis only: the probe is built, never run.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn narrow(x: u64) -> anyhow::Result<u32> { Ok(u32::try_from(x)?) }
#[inline(never)]
pub fn parse(s: &str) -> anyhow::Result<u64> { Ok(s.parse::<u64>()?) }
#[inline(never)]
pub fn addr(s: &str) -> anyhow::Result<std::net::SocketAddr> { Ok(s.parse::<std::net::SocketAddr>()?) }
#[inline(never)]
pub fn fmt_err(x: u64) -> anyhow::Result<String> {
    use std::fmt::Write;
    let mut s = String::new();
    write!(s, "{}", x)?;
    if x == 3 { return Err(std::fmt::Error.into()); }
    Ok(s)
}
#[inline(never)]
pub fn io(p: &str) -> anyhow::Result<Vec<u8>> { Ok(std::fs::read(p)?) }
#[inline(never)]
pub fn msg_str(x: u64) -> anyhow::Result<()> { if x == 2 { Err(anyhow::Error::msg("static message")) } else { Ok(()) } }
#[inline(never)]
pub fn msg_string(x: u64) -> anyhow::Result<()> { if x == 4 { Err(anyhow::anyhow!("formatted {}", x)) } else { Ok(()) } }

pub fn http_err(e: http::Error) -> anyhow::Error { e.into() }

fn main() {
    black_box(http_err as fn(http::Error) -> anyhow::Error);
    let n = black_box(std::env::args().count() as u64);
    let p = black_box("x");
    let mut errs: Vec<anyhow::Error> = Vec::new();
    if let Err(e) = narrow(black_box(u64::MAX)) { errs.push(e); }
    if let Err(e) = parse(p) { errs.push(e); }
    if let Err(e) = addr(p) { errs.push(e); }
    if let Err(e) = fmt_err(n) { errs.push(e); }
    if let Err(e) = io(p) { errs.push(e); }
    if let Err(e) = msg_str(n) { errs.push(e); }
    if let Err(e) = msg_string(n) { errs.push(e); }
    for e in &errs { println!("{:?} {}", e, e.backtrace()); }
    let e = errs.pop().unwrap();
    black_box(e.downcast::<std::num::TryFromIntError>().is_ok());
    drop(black_box(errs));
}
