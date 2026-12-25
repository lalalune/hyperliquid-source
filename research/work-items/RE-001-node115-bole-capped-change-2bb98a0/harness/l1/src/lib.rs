#![allow(dead_code)]
pub mod bole;

#[inline(never)]
pub fn keep() {
    bole::anchor();
}
