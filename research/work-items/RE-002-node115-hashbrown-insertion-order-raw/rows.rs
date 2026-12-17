//! Compile-only projections of the 24-byte row comparison at node #115 0x26cd140.
#![forbid(unsafe_code)]

use std::cmp::Reverse;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Row {
    secondary: u64,
    primary: u32,
    payload: [u8; 12],
}

const _: () = {
    assert!(std::mem::size_of::<Row>() == 24);
    assert!(std::mem::offset_of!(Row, primary) == 8);
};

pub fn order(rows: &mut [Row]) {
    rows.sort_by_key(|r| (Reverse(r.primary), r.secondary));
}

pub fn prior(rows: &mut [Row]) {
    rows.sort_by_key(|r| (r.secondary, r.primary));
}

pub fn ascending(rows: &mut [Row]) {
    rows.sort_by_key(|r| (r.primary, r.secondary));
}

pub fn signed(rows: &mut [Row]) {
    rows.sort_by_key(|r| (Reverse(r.primary as i32), r.secondary));
}
