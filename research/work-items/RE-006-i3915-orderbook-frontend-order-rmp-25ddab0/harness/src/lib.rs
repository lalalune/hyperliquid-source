// SPDX-License-Identifier: MIT
// Clean-room Rust reconstruction of Node #115 orderbook FrontendOrder MessagePack
// serializer (0x25ddab0..0x25ddf26, 1,142 B, rmp-serde 1.3.0 RuntimeConfig).
// Allocator model follows RE-002-node115-alloc-ring-row-units/probe.rs (MIT).

use serde::{Serialize, Serializer};
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;

extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

extern "Rust" {
    fn float_to_string(v: f64) -> String;
}

#[derive(Serialize)]
pub struct ApiCoin(pub String);

#[derive(Serialize, Clone, Copy)]
pub struct Oid(pub u64);

#[derive(Clone, Copy)]
pub struct FloatString(pub f64);

impl Serialize for FloatString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let txt = unsafe { float_to_string(self.0) };
        s.serialize_str(&txt)
    }
}

#[derive(Serialize, Clone, Copy)]
pub enum Side {
    #[serde(rename = "B")]
    Bid,
    #[serde(rename = "A")]
    Ask,
}

#[derive(Serialize, Clone, Copy)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

pub struct Cloid(pub [u8; 16]);

impl Serialize for Cloid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 34];
        buf[0] = b'0';
        buf[1] = b'x';
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, &b) in self.0.iter().enumerate() {
            buf[2 + i * 2] = HEX[(b >> 4) as usize];
            buf[2 + i * 2 + 1] = HEX[(b & 0xf) as usize];
        }
        s.serialize_str(std::str::from_utf8(&buf).unwrap())
    }
}

pub mod order_mod {
    use super::*;

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct FrontendOrder {
        pub coin: ApiCoin,
        pub side: Side,
        pub limit_px: FloatString,
        pub sz: FloatString,
        pub oid: Oid,
        pub timestamp: u64,
        pub trigger_condition: String,
        pub is_trigger: bool,
        pub trigger_px: FloatString,
        pub children: Vec<FrontendOrder>,
        pub is_position_tpsl: bool,
        pub reduce_only: bool,
        pub order_type: String,
        pub orig_sz: FloatString,
        pub tif: Option<Tif>,
        pub cloid: Option<Cloid>,
    }

    #[derive(Serialize)]
    pub struct SameCguHelper {
        pub p1: String,
        pub p2: String,
        pub p3: String,
        pub p4: String,
        pub p5: String,
        pub p6: String,
        pub p7: String,
        pub p8: String,
        pub k1: Option<Tif>,
        pub k2: Option<Tif>,
        pub c1: Option<Cloid>,
        pub c2: Option<Cloid>,
    }

    #[no_mangle]
    #[inline(never)]
    pub fn ser_named(o: &FrontendOrder) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(o)
    }

    #[no_mangle]
    #[inline(never)]
    pub fn ser_tuple(o: &FrontendOrder) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(o)
    }

    #[no_mangle]
    #[inline(never)]
    pub fn ser_same(h: &SameCguHelper) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        let _ = black_box(rmp_serde::to_vec_named(h));
        rmp_serde::to_vec(h)
    }
}

pub mod aux_mod {
    use super::order_mod::FrontendOrder;
    use super::*;

    #[derive(Serialize)]
    pub struct AuxHelper {
        pub coin: ApiCoin,
        pub oid: Oid,
        pub side: Side,
        pub s1: String,
        pub s2: String,
        pub b1: bool,
        pub b2: bool,
        pub f1: FloatString,
        pub f2: FloatString,
        pub timestamp: u64,
        pub children: Vec<FrontendOrder>,
    }

    #[no_mangle]
    #[inline(never)]
    pub fn ser_aux_named(a: &AuxHelper) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(a)
    }

    #[no_mangle]
    #[inline(never)]
    pub fn ser_aux_tuple(a: &AuxHelper) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(a)
    }

    #[no_mangle]
    #[inline(never)]
    pub fn ser_float(f: &FloatString) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        let _ = black_box(rmp_serde::to_vec_named(f));
        rmp_serde::to_vec(f)
    }
}
