//! Clean-room safe Rust reconstruction of 2 previously unmatched first-party
//! node #115 `orderbook` (#3915) FDEs:
//! - `0x23171a0..0x23172a9` (265 B): `Vec<Event712>::retain` (CGU 1)
//! - `0x5b2bc20..0x5b2bd29` (265 B): `Vec<Event712>::retain` (CGU 2)
//!
//! Independently authored with `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub struct Event712 {
    pub data: [u64; 89],
}
impl Drop for Event712 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("u");
        }
        black_box(&mut self.data);
    }
}

#[inline(never)]
fn pred_712(ctx: &u64, e: &Event712) -> bool {
    if black_box(false) {
        panic!("u");
    }
    black_box((ctx, e));
    black_box(e.data[0] >= *ctx)
}

#[inline(never)]
pub fn retain_712(v: &mut Vec<Event712>, ctx: &u64) {
    v.retain(|e| pred_712(ctx, e));
}

fn main() {
    let mut v: Vec<Event712> = black_box(Vec::new());
    let ctx = black_box(0u64);
    retain_712(&mut v, &ctx);
    black_box(v);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retain_712_filters_and_drops_removed_elements() {
        assert_eq!(core::mem::size_of::<Event712>(), 0x2c8);
        let mut v = vec![
            Event712 { data: [1; 89] },
            Event712 { data: [5; 89] },
            Event712 { data: [2; 89] },
            Event712 { data: [9; 89] },
        ];
        retain_712(&mut v, &4);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].data[0], 5);
        assert_eq!(v[1].data[0], 9);
    }
}
