//! Checked arithmetic of the amounts. The target's functions come from a macro, so each has one location.
use crate::report;
use std::panic::Location;

pub fn add(a: i64, b: i64) -> i64 {
    match a.checked_add(b) {
        Some(sum) => sum,
        None => {
            report(0, Location::caller());
            a.saturating_add(b)
        }
    }
}

pub fn sub(a: i64, b: i64) -> i64 {
    match a.checked_sub(b) {
        Some(difference) => difference,
        None => {
            report(0, Location::caller());
            a.saturating_sub(b)
        }
    }
}

pub fn decrease(a: u64, b: u64) -> u64 {
    match a.checked_sub(b) {
        Some(difference) => difference,
        None => {
            report(0, Location::caller());
            a.saturating_sub(b)
        }
    }
}

pub fn raise(a: &mut i64, b: i64) {
    *a = add(*a, b);
}

pub fn lower(a: &mut i64, b: i64) {
    *a = sub(*a, b);
}

pub fn signed(x: u64) -> i64 {
    i64::try_from(x).unwrap()
}

pub fn unsigned(x: i64) -> u64 {
    if x > 0 {
        x as u64
    } else {
        0
    }
}
