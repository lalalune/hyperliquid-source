#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room `#![forbid(unsafe_code)]` reconstruction of 17 unmatched Node #115 `evm-rpc` (`#3922`)
//! `core::ptr::drop_in_place` FDEs (`+1,688 B`):
//!
//! 1. `Pair32` (`60 B` x 1): `0x1703ad0`
//! 2. `Option<Pair32>` (`73 B` x 8): `0x14a81e0`, `0x1537720`, `0x15895e0`, `0x17040a0`,
//!    `0x1718b10`, `0x1883da0`, `0x1d9c750`, `0x22ffec0`
//! 3. `Result<Bytes, serde_json::Error>` (`140 B` x 4 -> 100% raw-equal):
//!    `0x1703b10`, `0x1704150`, `0x3f1d2a0`, `0x3f21760`
//! 4. `Result<DropEnum22, serde_json::Error>` (`121 B` x 4):
//!    `0x1588e50`, `0x1703c40`, `0x26a9c70`, `0x3f1f520`

use bytes::Bytes;
use std::any::Any;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(u8)]
pub enum DropEnum22 {
    V0([u64; 3]),
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
}

#[inline(never)]
fn hook(p: &mut DropEnum22) {
    if std::hint::black_box(false) {
        panic!("u");
    }
    std::hint::black_box(p);
}

impl Drop for DropEnum22 {
    #[inline(never)]
    fn drop(&mut self) {
        hook(self);
    }
}

pub struct Pair32(pub DropEnum22, pub DropEnum22);

#[inline(never)]
pub fn keep_pair32(x: Pair32) -> Box<dyn Any> {
    Box::new(x)
}

#[inline(never)]
pub fn keep_opt_pair32(x: Option<Pair32>) -> Box<dyn Any> {
    Box::new(x)
}

#[inline(never)]
pub fn keep_res_bytes(x: Result<Bytes, serde_json::Error>) -> Box<dyn Any> {
    Box::new(x)
}

#[inline(never)]
pub fn keep_res_enum22(x: Result<DropEnum22, serde_json::Error>) -> Box<dyn Any> {
    Box::new(x)
}

#[inline(never)]
pub fn keep_io_err(x: std::io::Error) {
    drop(x);
}

#[used]
pub static K1: fn(Pair32) -> Box<dyn Any> = keep_pair32;
#[used]
pub static K2: fn(Option<Pair32>) -> Box<dyn Any> = keep_opt_pair32;
#[used]
pub static K3: fn(Result<Bytes, serde_json::Error>) -> Box<dyn Any> = keep_res_bytes;
#[used]
pub static K4: fn(Result<DropEnum22, serde_json::Error>) -> Box<dyn Any> = keep_res_enum22;
#[used]
pub static K_IO: fn(std::io::Error) = keep_io_err;

fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boxes_and_drops_all_four_evm_rpc_result_and_pair_shapes() {
        let p = keep_pair32(Pair32(DropEnum22::V0([1, 2, 3]), DropEnum22::V1));
        drop(p);
        let opt_some = keep_opt_pair32(Some(Pair32(DropEnum22::V2, DropEnum22::V3)));
        let opt_none = keep_opt_pair32(None);
        drop(opt_some);
        drop(opt_none);
        let rb_ok = keep_res_bytes(Ok(Bytes::from_static(b"{}")));
        let err = serde_json::from_str::<u64>("bad").unwrap_err();
        let rb_err = keep_res_bytes(Err(err));
        drop(rb_ok);
        drop(rb_err);
        let re_ok = keep_res_enum22(Ok(DropEnum22::V0([4, 5, 6])));
        let err2 = serde_json::from_str::<u64>("{").unwrap_err();
        let re_err = keep_res_enum22(Err(err2));
        drop(re_ok);
        drop(re_err);
    }
}
