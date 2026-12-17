#![forbid(unsafe_code)]
#![allow(dead_code)]

mod events;

#[inline(never)]
pub fn anchor_all() {
    events::anchor();
}
