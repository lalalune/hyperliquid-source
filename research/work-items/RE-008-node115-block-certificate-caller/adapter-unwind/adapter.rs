//! Offline ABI projection. Pair owns two live counted pointers. Helpers consume
//! only the last reference. Error variants model the success niche only.
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicUsize, Ordering};
#[repr(C)]
pub struct Pair(Block, List);
#[repr(transparent)]
pub struct Block(*mut AtomicUsize);
#[repr(transparent)]
pub struct List(*mut AtomicUsize);
unsafe extern "Rust" {
    fn release_block(b: &mut Block);
    fn release_list(l: &mut List);
    fn check(p: &Pair, d: &[u8; 50]) -> Result<(), Error>;
}
impl Drop for Block {
    fn drop(&mut self) {
        unsafe {
            if (*self.0).fetch_sub(1, Ordering::Release) == 1 {
                std::sync::atomic::fence(Ordering::Acquire);
                release_block(self)
            }
        }
    }
}
impl Drop for List {
    fn drop(&mut self) {
        unsafe {
            if (*self.0).fetch_sub(1, Ordering::Release) == 1 {
                std::sync::atomic::fence(Ordering::Acquire);
                release_list(self)
            }
        }
    }
}
#[inline(never)]
fn validate(p: &Pair, d: &[u8; 50]) -> Result<(), Error> {
    unsafe { check(p, d) }
}
#[repr(u8)]
pub enum ErrorTag {
    E0,
    E1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E16,
    E17,
    E18,
    E19,
    E20,
    E21,
    E22,
    E23,
    E24,
    E25,
    E26,
    E27,
    E28,
    E29,
    E30,
    E31,
    E32,
    E33,
    E34,
    E35,
    E36,
    E37,
    E38,
    E39,
    E40,
    E41,
    E42,
    E43,
    E44,
    E45,
}

#[repr(C, align(8))]
pub struct Error(ErrorTag, [MaybeUninit<u8>; 71]);
#[no_mangle]
pub fn adapt(p: Pair, d: &[u8; 50]) -> Result<Pair, Error> {
    validate(&p, d)?;
    Ok(p)
}
