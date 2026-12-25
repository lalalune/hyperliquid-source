#![allow(dead_code)]
pub mod bole;
pub mod meta;
pub mod qtys;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

#[inline(never)]
pub fn anchor_all() {
    bole::anchor();
}
