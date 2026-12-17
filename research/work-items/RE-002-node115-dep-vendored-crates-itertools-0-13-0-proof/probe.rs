#![allow(dead_code)]
mod size_hint;
mod zip_eq_impl;

#[no_mangle]
pub fn step<'a>(it: &mut zip_eq_impl::ZipEq<std::slice::Iter<'a, [u8; 72]>, std::slice::Iter<'a, [u8; 136]>>) -> Option<(&'a [u8; 72], &'a [u8; 136])> {
    it.next()
}
