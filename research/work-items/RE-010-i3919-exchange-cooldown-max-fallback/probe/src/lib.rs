//! Source-shape probes for node 115 cooldown 0x2c59360 (MIT). None reproduces the target.
use chrono::{NaiveDate, NaiveDateTime, NaiveTime, TimeDelta};
use std::cmp::Ordering;
use std::hint::black_box;

#[repr(C)]
pub struct C {
    prefix: [u8; 0x60],
    now: NaiveDateTime,
}

#[no_mangle]
pub extern "Rust" fn other_time(t: &NaiveTime, d: TimeDelta) -> (NaiveTime, i64) {
    t.overflowing_add_signed(d)
}

#[no_mangle]
pub extern "Rust" fn other_date(t: NaiveDate, d: TimeDelta) -> Option<NaiveDate> {
    t.checked_add_signed(d)
}

#[no_mangle]
pub extern "Rust" fn other_datetime(t: NaiveDateTime) -> Option<NaiveDateTime> {
    t.checked_add_signed(black_box(TimeDelta::days(3)))
}

#[no_mangle]
pub extern "Rust" fn v_val(owner: &C, at: &NaiveDateTime) -> bool {
    owner.now > at.checked_add_signed(TimeDelta::days(183)).unwrap_or(NaiveDateTime::MAX)
}

#[no_mangle]
pub extern "Rust" fn v_ref(owner: &C, at: &NaiveDateTime) -> bool {
    owner.now > *at.checked_add_signed(TimeDelta::days(183)).as_ref().unwrap_or(&NaiveDateTime::MAX)
}

#[no_mangle]
pub extern "Rust" fn v_cmp(owner: &C, at: &NaiveDateTime) -> bool {
    owner.now.cmp(&at.checked_add_signed(TimeDelta::days(183)).unwrap_or(NaiveDateTime::MAX)) == Ordering::Greater
}

#[no_mangle]
pub extern "Rust" fn v_lt(owner: &C, at: &NaiveDateTime) -> bool {
    at.checked_add_signed(TimeDelta::days(183)).unwrap_or(NaiveDateTime::MAX) < owner.now
}

#[no_mangle]
pub extern "Rust" fn v_map(owner: &C, at: &NaiveDateTime) -> bool {
    at.checked_add_signed(TimeDelta::days(183)).map_or(false, |e| owner.now > e)
}

#[no_mangle]
pub extern "Rust" fn v_copy_val(owner: &C, at: &NaiveDateTime) -> bool {
    let now = owner.now;
    now > at.checked_add_signed(TimeDelta::days(183)).unwrap_or(NaiveDateTime::MAX)
}

#[no_mangle]
pub extern "Rust" fn v_copy_ref(owner: &C, at: &NaiveDateTime) -> bool {
    let now = owner.now;
    let end = at.checked_add_signed(TimeDelta::days(183));
    now > *end.as_ref().unwrap_or(&NaiveDateTime::MAX)
}

#[no_mangle]
pub extern "Rust" fn v_copy_match(owner: &C, at: &NaiveDateTime) -> bool {
    let now = owner.now;
    let end = at.checked_add_signed(TimeDelta::days(183));
    let end = match &end {
        Some(e) => e,
        None => &NaiveDateTime::MAX,
    };
    now > *end
}
