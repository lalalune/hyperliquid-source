// SPDX-License-Identifier: MIT
use std::hint::black_box;
use std::io::Write;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Build devices, not claims about the node (see README): other users of the io::Error and
// serde_json::Error drops, a boxed io::Error (its vtable takes the drop's address) and a
// Vec<u64>::reserve, so that drop_in_place::<io::Error> and do_reserve_and_handle stay
// out of line with their pointer and layout arguments, as the #115 callees 0x46ec7e0 and
// 0x43bd910 are.
pub mod other {
    use super::*;
    #[inline(never)]
    pub fn w1(v: &mut Vec<u8>, x: &u64) -> serde_json::Result<()> { serde_json::to_writer(v, &(x, "a")) }
    #[inline(never)]
    pub fn e1(r: std::io::Result<usize>) -> usize { r.unwrap_or(1) }
    #[inline(never)]
    pub fn e2(f: &mut std::fs::File, b: &[u8]) -> bool { f.write_all(b).is_ok() }
    #[inline(never)]
    pub fn e3(e: std::io::Error) -> serde_json::Error { serde_json::Error::io(e) }
    #[inline(never)]
    pub fn e4(s: &str) -> bool { serde_json::from_str::<chrono::NaiveDate>(s).is_ok() }
    #[inline(never)]
    pub fn e5(d: &chrono::NaiveDate) -> bool { serde_json::to_vec(d).is_ok() }
    #[inline(never)]
    pub fn e6(e: serde_json::Error) { drop(e) }
    #[inline(never)]
    pub fn e8(v: &mut Vec<u64>, n: usize) { v.reserve(n) }
    #[inline(never)]
    pub fn e7(e: std::io::Error) -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) }
}

fn main() {
    black_box(<chrono::NaiveDate as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const ());
    black_box(other::w1 as *const ());
    black_box(other::e1 as *const ());
    black_box(other::e2 as *const ());
    black_box(other::e3 as *const ());
    black_box(other::e4 as *const ());
    black_box(other::e5 as *const ());
    black_box(other::e6 as *const ());
    black_box(other::e7 as *const ());
    black_box(other::e8 as *const ());
}
