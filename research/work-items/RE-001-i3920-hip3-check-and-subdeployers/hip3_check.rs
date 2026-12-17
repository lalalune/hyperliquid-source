#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Independently authored node #115 `dex-registry` HIP-3 clearinghouse check
//! (`l1/src/dex_registry/clearinghouses.rs:17`, `Exchange<Aux>` monomorphizations).
//!
//! Compiles with `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 --crate-type=bin
//! -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1 --emit=obj`)
//! to reproduce three strictly disjoint first-party `.text` FDEs (`3 x 308 B = 924 B`):
//! - `0x2bee530..0x2bee664` (`Exchange(+0x7c8)::check_hip3_clearinghouse_asset`, copy 1)
//! - `0x54c9810..0x54c9944` (`Exchange(+0x1338)::check_hip3_clearinghouse_asset`)
//! - `0x54c9950..0x54c9a84` (`Exchange(+0x7c8)::check_hip3_clearinghouse_asset`, copy 2)

use ext::Clearinghouse;
use std::sync::LazyLock;

#[repr(u16)]
#[derive(Debug)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    UnknownPdi = 0x156,
    NameTooLong(*const String) = 0x158,
    Hip3Disabled = 0x178,
}

#[inline(never)]
fn opaque_may_unwind(p: &mut L1Err) {
    let tag = match p {
        L1Err::Pad(a) => a[0],
        L1Err::UnknownPdi => 1,
        L1Err::NameTooLong(_) => 2,
        L1Err::Hip3Disabled => 3,
    };
    if core::hint::black_box(tag) == 99 {
        *p = L1Err::Pad([0; 6]);
        panic!("drop");
    }
}

impl Drop for L1Err {
    #[inline(never)]
    fn drop(&mut self) {
        opaque_may_unwind(self);
    }
}

#[repr(C)]
pub struct ExchangeCh7c0 {
    pub _pad0: [u8; 0x90],
    pub field_90: [u8; 8],
    pub _pad2: [u8; 0x7c0 - 0x98],
    pub chs: Vec<Clearinghouse>,
    pub field_7d8: [u8; 8],
}

#[repr(C)]
pub struct ExchangeCh1330 {
    pub _pad0: [u8; 0x90],
    pub field_90: [u8; 8],
    pub _pad2: [u8; 0x1330 - 0x98],
    pub chs: Vec<Clearinghouse>,
    pub field_1348: [u8; 8],
}

#[inline(never)]
pub fn check_4c8(slot: &mut [u64; 2], asset: &usize) -> bool {
    slot[0] = core::hint::black_box(slot[0]);
    core::hint::black_box((slot as *const _ as usize) ^ (asset as *const _ as usize)) == 1
}

#[inline(never)]
fn init_lazy_308() -> u64 {
    core::hint::black_box(1u64)
}

static LAZY_308: LazyLock<u64> = LazyLock::new(init_lazy_308);

#[repr(u16)]
pub enum CheckRes {
    Pad([u128; 6]) = 0,
    UnknownPdi = 0x156,
    Hip3Disabled = 0x178,
    Ok = 0x1a2,
}

#[inline(never)]
pub fn dex_ex_ch7c0_hip3_check_308(ex: &mut ExchangeCh7c0, asset: usize) -> CheckRes {
    let pdi = asset / 10_000;
    let ch = ex.chs.get_mut(pdi).ok_or(L1Err::UnknownPdi).unwrap();
    if ch.kind_niche != i64::MIN && ch.flag_468 != 0 {
        return CheckRes::Hip3Disabled;
    }
    if check_4c8(&mut ch.field_4c8, &asset) {
        let _ = &*LAZY_308;
    }
    CheckRes::Ok
}

#[inline(never)]
pub fn dex_ex_ch1330_hip3_check_308(ex: &mut ExchangeCh1330, asset: usize) -> CheckRes {
    let pdi = asset / 10_000;
    let ch = ex.chs.get_mut(pdi).ok_or(L1Err::UnknownPdi).unwrap();
    if ch.kind_niche != i64::MIN && ch.flag_468 != 0 {
        return CheckRes::Hip3Disabled;
    }
    if check_4c8(&mut ch.field_4c8, &asset) {
        let _ = &*LAZY_308;
    }
    CheckRes::Ok
}

fn main() {
    core::hint::black_box(dex_ex_ch7c0_hip3_check_308 as *const () as usize);
    core::hint::black_box(dex_ex_ch1330_hip3_check_308 as *const () as usize);
    core::hint::black_box(check_4c8 as *const () as usize);
}
