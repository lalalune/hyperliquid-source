#![allow(dead_code)]
pub mod bole;
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);
#[inline(never)]
pub fn keep() {
    bole::keep();
}
