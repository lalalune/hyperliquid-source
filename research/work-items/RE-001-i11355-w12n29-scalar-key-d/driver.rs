// SPDX-License-Identifier: MIT
#[path = "wrapper.rs"] mod wrapper;
use std::io::{self, BufRead};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
static TAG: AtomicU64 = AtomicU64::new(0);
static PAYLOAD: AtomicU64 = AtomicU64::new(0);
static KEYS: AtomicU64 = AtomicU64::new(0);
static SCALARS: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn write_key(state: *mut u8, bytes: *const u8, len: usize) -> wrapper::Pair {
    unsafe { assert_eq!(std::slice::from_raw_parts(bytes, len), b"d"); *state = 0x5a; }
    KEYS.fetch_add(1, Relaxed);
    wrapper::Pair { tag: TAG.load(Relaxed), payload: PAYLOAD.load(Relaxed) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn write_scalar(out: *mut u64, state: *mut u8, value: f64) {
    SCALARS.fetch_add(1, Relaxed);
    unsafe { *out = 0x1234; *out.add(1) = value.to_bits(); *out.add(2) = *state as u64; }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line.split_whitespace().map(|s| u64::from_str_radix(s,16).unwrap()).collect();
        let mut state = [0u8; 12]; state[11] = v[0] as u8;
        let mut out = [0xcccccccccccccccc; 5];
        TAG.store(v[1],Relaxed); PAYLOAD.store(v[2],Relaxed); KEYS.store(0,Relaxed); SCALARS.store(0,Relaxed);
        unsafe { wrapper::scalar_key_d(out.as_mut_ptr().add(1),state.as_mut_ptr(), f64::from_bits(v[3])); }
        assert_eq!(out[0],0xcccccccccccccccc); assert_eq!(out[4],0xcccccccccccccccc);
        println!("{:x} {:x} {:x} {:x} {:x}",out[1],out[2],out[3],KEYS.load(Relaxed),SCALARS.load(Relaxed));
    }
}
