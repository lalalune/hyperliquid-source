#[path = "../../../../src/node115-u64-key-hash/lib.rs"]
mod hash;
use std::arch::x86_64::*;
#[repr(C)]
pub struct Meta {
    pairs: Vec<[u64; 4]>,
    other: [usize; 6],
    table: Table,
    seeds: [u64; 2],
}
#[repr(C)]
pub struct Table {
    rows: Vec<[u64; 3]>,
    ctrl: *const u8,
    mask: usize,
    other: [usize; 2],
}
#[inline(never)]
fn digest(a: u64, b: u64, token: u64) -> u64 {
    hash::fresh_hash(a, b, token)
}
#[inline(never)]
unsafe fn probe(t: &Table, h: u64, key: &u64) -> Option<usize> {
    unsafe {
        let rows = t.rows.as_slice();
        let tag = (h >> 57) as i8;
        let mut pos = h as usize & t.mask;
        let mut step = 0usize;
        loop {
            let g = _mm_loadu_si128(t.ctrl.add(pos).cast());
            let mut bits = _mm_movemask_epi8(_mm_cmpeq_epi8(g, _mm_set1_epi8(tag))) as u16;
            while bits != 0 {
                let lane = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let i = (pos + lane) & t.mask;
                let row = *t.ctrl.cast::<usize>().sub(i).sub(1);
                if *key == rows[row][1] {
                    return Some(row);
                }
            }
            if _mm_movemask_epi8(_mm_cmpeq_epi8(g, _mm_set1_epi8(-1))) != 0 {
                return None;
            }
            step += 16;
            pos = (pos + step) & t.mask;
        }
    }
}
/// # Safety
/// With multiple rows, ctrl points into one live allocation with mask+1
/// aligned initialized usize buckets immediately before it, and at least
/// mask+16 initialized control bytes from it. Require a reachable empty or hit.
#[unsafe(no_mangle)]
pub unsafe fn tick(m: &Meta, pair: usize) -> u64 {
    let token = m.pairs[pair][0];
    let t = &m.table;
    let hit = match t.rows.len() {
        0 => false,
        1 => token == t.rows[0][1],
        _ => {
            let h = digest(m.seeds[0], m.seeds[1], token);
            unsafe { probe(t, h, &token) }.map(|i| &t.rows[i]).is_some()
        }
    };
    if hit { 1000 } else { 0 }
}
// Keep the reference-taking ABI observable across the call boundary.
#[used]
static FIND: unsafe fn(&Table, u64, &u64) -> Option<usize> = probe;
fn main() {}
