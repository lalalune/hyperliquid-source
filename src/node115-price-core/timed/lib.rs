//! Node #115 timed price projection at 0x3be5790.
#![forbid(unsafe_code)]
use node115_base::{bucket_guard::BucketGuard, time::NaiveDateTime};

#[repr(C)]
pub struct Auction {
    pub occupied: u8,
    pub reserved_08: u64,
    pub guard: BucketGuard,
    pub reserved_20: u64,
    pub start: u64,
    pub reserved_30: u64,
    pub floor: u64,
}

#[derive(Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Tag {
    Occupied = 0x18c,
    TooEarly = 0x18d,
    BelowFloor = 0xc4,
    Price = 0x1a2,
}

#[repr(C)]
pub struct Quote {
    pub tag: Tag,
    pub price: u64,
}

/// Only Price replaces the payload. Invalid bucket dates panic in the foundation helper.
pub fn quote<'a>(out: &'a mut Quote, slot: &Auction, now: &NaiveDateTime) -> &'a mut Quote {
    out.tag = calculate(slot, now, &mut out.price);
    out
}

#[inline(always)]
fn calculate(slot: &Auction, now: &NaiveDateTime, result: &mut u64) -> Tag {
    if slot.occupied != 0 {
        return Tag::Occupied;
    }
    let start = slot.guard.last_bucket_start_time();
    if start > *now {
        return Tag::TooEarly;
    }
    let delta = now.signed_duration_since(start);
    let secs = delta.num_seconds();
    let nanos = delta.subsec_nanos();
    let seconds = (secs as f64 + nanos as f64 / 1e9).max(0.0);
    let millis = if seconds < f64::INFINITY {
        (seconds * 1000.0).round()
    } else {
        0.0
    };
    let elapsed = bounded(millis);
    let Some(span) = slot.start.checked_sub(slot.floor) else {
        return Tag::BelowFloor;
    };
    let factor = (1.0 - elapsed as u64 as f64 / slot.guard.bucket_millis as f64).max(0.0);
    let price = if factor <= 1.01 {
        let amount = factor * span as f64;
        let capped = bounded(amount);
        (capped as u64).checked_add(slot.floor)
    } else {
        None
    }
    .unwrap_or(slot.floor);
    *result = price;
    Tag::Price
}

fn cap(v: f64) -> f64 {
    if v > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        v
    }
}

fn bounded(x: f64) -> f64 {
    if x < f64::INFINITY {
        cap(x)
    } else {
        0.0
    }
}

/// Logical fields of the gas reply at 0x2f055b0, independent of its memory layout.
#[derive(Debug, PartialEq)]
pub struct GasInfo {
    pub current: Option<f64>,
    pub end: Option<f64>,
    pub start: f64,
    pub start_seconds: u64,
    pub duration_seconds: u64,
}

/// Project a canonical slot (occupied 0 or 1) with one decimals byte per token.
/// In this caller +0x08 is the occupied value and +0x30 indexes token metadata.
/// Invalid bucket dates and missing tokens panic even for occupied slots.
pub fn gas_info(slot: &Auction, now: &NaiveDateTime, token_decimals: &[u8]) -> GasInfo {
    let start = slot.guard.last_bucket_start_time();
    let decimals = token_decimals[slot.reserved_30 as usize];
    // Repeated binary64 multiplication first differs from decimal parsing at 25.
    let divisor = (0..decimals).fold(1.0, |d, _| d * 10.0);
    let scale = |word: u64| word as f64 / divisor;
    let mut result = Quote {
        tag: Tag::Occupied,
        price: 0,
    };
    quote(&mut result, slot, now);
    GasInfo {
        current: (result.tag == Tag::Price).then(|| scale(result.price)),
        end: (slot.occupied != 0).then(|| scale(slot.reserved_08)),
        start: scale(slot.start),
        start_seconds: start.and_utc().timestamp().max(0) as u64,
        duration_seconds: slot.guard.bucket_millis / 1000,
    }
}
