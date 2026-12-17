// SPDX-License-Identifier: MIT
// Independently authored from node #115 static observations. Valid tables only.
use std::arch::x86_64::*;
#[repr(C)]
pub struct Table {
    pub ctrl: *mut u8,
    pub mask: usize,
    pub growth: usize,
    pub items: usize,
    pub seed: u64,
}
unsafe extern "C" {
    static GLOBAL_SEED: u64;
    #[cold]
    fn storage_reserve(table: *mut Table, additional: usize, seed: *const u64, mode: u8);
}
#[inline(always)]
fn fold(a: u64, b: u64) -> u64 {
    let product = (a as u128) * (b as u128);
    product as u64 ^ (product >> 64) as u64
}
/// # Safety
/// Table has mirrored controls, reverse 104-byte rows with initialized keys,
/// at least one EMPTY control, and power-of-two buckets. Key/output/header do
/// not alias and are 8-byte aligned. Output has 48 writable bytes. Reserve preserves key and seeds.
/// Unwritten occupied tail bytes are intentionally preserved.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn storage_entry(out: *mut u64, table: *mut Table, key: *const [u64; 4]) -> *mut u64 {
    unsafe {
        let global = GLOBAL_SEED;
        let k = *key;
        let hash = fold(fold(k[1] ^ global, k[0] ^ (*table).seed) ^ k[2], k[3] ^ global);
        let wanted = _mm_set1_epi8((hash >> 57) as i8);
        let ctrl = (*table).ctrl;
        let mask = (*table).mask;
        let mut pos = hash as usize;
        let mut step = 0usize;
        loop {
            pos &= mask;
            let group = _mm_loadu_si128(ctrl.add(pos).cast());
            let mut candidates = _mm_movemask_epi8(_mm_cmpeq_epi8(group, wanted)) as u16;
            while candidates != 0 {
                let index = (pos + candidates.trailing_zeros() as usize) & mask;
                let end = ctrl.sub(index * 104);
                let row_key = end.sub(104).cast::<[u64; 4]>();
                if *row_key == *key {
                    out.add(1).write(end as u64);
                    out.add(2).write(table as u64);
                    out.write(0);
                    return out;
                }
                candidates &= candidates - 1;
            }
            if _mm_movemask_epi8(_mm_cmpeq_epi8(group, _mm_set1_epi8(-1))) != 0 {
                break;
            }
            step += 16;
            pos = pos.wrapping_add(step);
        }
        if (*table).growth == 0 {
            storage_reserve(table, 1, &raw const (*table).seed, 1);
        }
        out.write(table as u64);
        out.add(1).write(hash);
        out.add(2).cast::<[u64; 4]>().write_unaligned(*key);
        out
    }
}
