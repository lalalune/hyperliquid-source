#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use log4rs::encode::{Encode, pattern::PatternEncoder, writer::simple::SimpleWriter};
#[inline(never)]
pub fn f(p: &str) -> Vec<u8> { let e = PatternEncoder::new(p); let mut w = SimpleWriter(Vec::new()); let r = log::Record::builder().args(format_args!("x")).build(); e.encode(&mut w, &r).unwrap(); w.0 }
fn main() { std::hint::black_box(f(std::hint::black_box("{I} {T} {m}"))); }
