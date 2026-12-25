#![allow(dead_code, improper_ctypes)]
pub mod bole;
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[global_allocator]
static A: Je = Je;
#[no_mangle]
pub extern "C" fn probe_keep(u: &bole::user_state::UserBole, a: &bole::user_state::Req, b: &bole::user_state::Req, o: &mut [u8; 2]) {
    use bole::user_state::*;
    let ra = apply(u, a);
    o[0] = matches!(ra, Ok((Some(_), _))) as u8;
    let rb = apply(u, b);
    o[1] = rb.is_err() as u8;
}
#[no_mangle]
pub extern "C" fn probe_company() {
    use bole::user_state::*;
    std::hint::black_box((company_get as fn(&Reserves, u64, u64) -> u64, company_collect as fn(std::collections::BTreeMap<u64, Legs>) -> Vec<(u64, Legs)>, company_user_get as fn(&UserBole, u64) -> Option<u64>, d2 as fn(&mut std::collections::BTreeMap<u64, Legs>, u64, Legs) -> bool, d4 as fn(Vec<(u64, Legs)>) -> std::collections::BTreeMap<u64, Legs>));
}
