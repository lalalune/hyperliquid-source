// SPDX-License-Identifier: MIT
use node115_overflow_event::overflow_event::{overflow_event, Kind};

// Each arithmetic family records a distinct site for the same event kind.
#[inline(always)]
fn balance_limit() {
    overflow_event(Kind::K0);
}
#[inline(always)]
fn size_limit() {
    overflow_event(Kind::K0);
}
#[inline(always)]
fn size_change() {
    overflow_event(Kind::K0);
}
#[inline(always)]
fn notional_limit() {
    overflow_event(Kind::K0);
}
