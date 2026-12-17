// MIT. Independently authored from #115 instruction and ABI observations.
#![allow(dead_code)]
use std::sync::atomic::{AtomicU32, Ordering};
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp { pub date: i32, pub seconds: u32, pub nanos: u32 }
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Time { pub seconds: u32, pub nanos: u32 }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Added { pub seconds: u32, pub nanos: u32, pub carry: i64 }
#[repr(C)]
pub union LazyValue { pub stamp: Stamp, pub initializer: unsafe fn() -> Stamp }
#[repr(C)]
pub struct Lazy { pub value: LazyValue, pub state: AtomicU32 }
const MAX: Stamp = Stamp { date: 0x7fffd6de, seconds: 86399, nanos: 999999999 };
extern "Rust" {
    fn clock() -> Stamp;
    fn duration(seconds: f64) -> (u64, u32);
    fn add_time(time: &Time, seconds: i64, nanos: i32) -> Added;
    fn add_date(date: i32, days: i32) -> i32;
    // Opaque Once helper; only its caller's argument construction is modeled.
    fn force(state: &AtomicU32, ignore_poison: bool, context: &mut &mut *mut LazyValue,
             table: *const u8, location: *const u8);
    static mut START: Lazy;
    static TABLE: u8;
    static LOCATION: u8;
}
#[no_mangle]
pub unsafe fn grace_predicate() -> bool {
    let now = clock();
    let lazy = &raw mut START;
    if (*lazy).state.load(Ordering::Acquire) != 0 {
        let mut value = &raw mut (*lazy).value;
        force(&(*lazy).state, true, &mut &mut value, &raw const TABLE, &raw const LOCATION);
    }
    let start = (*lazy).value.stamp;
    let (whole, fraction) = duration(180.0);
    let total = ((whole as u128) * 1_000_000_000 + fraction as u128)
        .min(i64::MAX as u128) as i64;
    let out = add_time(&Time { seconds: start.seconds, nanos: start.nanos },
        total / 1_000_000_000, (total % 1_000_000_000) as i32);
    let carry = out.carry as u64;
    let deadline = if carry.wrapping_add(0xffdf3b645a1cac08) <= 0xffbe76c8b4395810
        || carry.wrapping_add(0xffff574000000000) < 0xfffeae7ffffeae81 {
        MAX
    } else {
        let date = add_date(start.date, (out.carry / 86400) as i32);
        if date == 0 { MAX } else { Stamp { date, seconds: out.seconds, nanos: out.nanos } }
    };
    (now.date, now.seconds, now.nanos) < (deadline.date, deadline.seconds, deadline.nanos)
}
