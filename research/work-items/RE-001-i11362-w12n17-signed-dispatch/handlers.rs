// SPDX-License-Identifier: MIT
// Independently authored from the #115 machine-level contract.
#![allow(clippy::missing_safety_doc)]
#[repr(C)]
pub struct State { pub prefix: [u8; 40], pub words: *mut [u64; 4], pub len: usize }
fn signed_less(a: [u64;4], b: [u64;4]) -> bool {
    if (a[3] ^ b[3]) >> 63 != 0 { return a[3] >> 63 != 0; }
    for i in (0..4).rev() { if a[i] != b[i] { return a[i] < b[i]; } }
    false
}
#[inline(always)]
unsafe fn compare(s: *mut State, greater: bool) -> u8 {
    let n = (*s).len;
    if n < 2 { return 44; }
    (*s).len = n - 1;
    let a = *(*s).words.add(n - 1);
    let b = *(*s).words.add(n - 2);
    let yes = if greater { signed_less(b,a) } else { signed_less(a,b) };
    *(*s).words.add(n - 2) = [yes as u64, 0, 0, 0];
    0
}
#[no_mangle]
pub unsafe extern "C" fn op_slt(s: *mut State) -> u8 { compare(s, false) }
#[no_mangle]
pub unsafe extern "C" fn op_sgt(s: *mut State) -> u8 { compare(s, true) }
