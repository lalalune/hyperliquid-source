//! Standalone #115 spot admission comparison. Gaps preserve only observed offsets.
use std::collections::BTreeSet;
#[repr(C)]
pub struct Map<T> {
    pub cap: usize,
    pub rows: *const T,
    pub count: usize,
    pub table: [usize; 4],
    pub k0: u64,
    pub k1: u64,
}
pub type Route = [u64; 3];
pub type Asset = [u64; 20];
#[repr(C)]
pub struct State {
    pub pad: [usize; 3],
    pub tokens: *const [u64; 4],
    pub len: usize,
    pub gap: [usize; 6],
    pub routes: Map<Route>,
    pub skip: [usize; 9],
    pub assets: Map<Asset>,
    pub tail: [usize; 28],
    pub excluded: BTreeSet<u64>,
}
#[path = "../node115-u64-key-hash/lib.rs"]
mod keys;
#[inline(never)]
pub fn hash(x: u64, y: u64, z: u64) -> u64 {
    keys::fresh_hash(x, y, z)
}
/// # Safety
/// Requires the valid multi-row table described on spot_gate.
#[inline(never)]
pub unsafe fn route(m: &Map<Route>, h: u64, k: &u64) -> Option<usize> {
    unsafe { probe(m, h, k, 1) }
}
/// # Safety
/// Requires the valid multi-row table described on spot_gate.
#[inline(never)]
pub unsafe fn asset(m: &Map<Asset>, h: u64, k: &u64) -> Option<usize> {
    unsafe { probe(m, h, k, 19) }
}
#[inline(always)]
unsafe fn probe<const N: usize>(m: &Map<[u64; N]>, h: u64, k: &u64, pos: usize) -> Option<usize> {
    unsafe {
        let mask = m.table[1];
        let controls = m.table[0] as *const u8;
        let mut at = h as usize & mask;
        let mut step = 0;
        loop {
            let group = &*controls.add(at).cast::<[u8; 16]>();
            for (lane, tag) in group.iter().enumerate() {
                if *tag == (h >> 57) as u8 {
                    let i = *controls.cast::<usize>().sub(((at + lane) & mask) + 1);
                    if std::slice::from_raw_parts(m.rows, m.count)[i][pos] == *k {
                        return Some(i);
                    }
                }
            }
            if group.contains(&255) {
                return None;
            }
            step += 16;
            at = (at + step) & mask;
        }
    }
}
unsafe fn lookup<const N: usize>(
    m: &Map<[u64; N]>,
    k: &u64,
    pos: usize,
    find: unsafe fn(&Map<[u64; N]>, u64, &u64) -> Option<usize>,
) -> Option<*const [u64; N]> {
    unsafe {
        let i = match m.count {
            0 => return None,
            1 => {
                if *k == (*m.rows)[pos] {
                    0
                } else {
                    return None;
                }
            }
            _ => {
                let i = find(m, hash(m.k0, m.k1, *k), k)?;
                assert_index(i, m.count);
                if N == 20 && m.rows.is_null() {
                    return None;
                }
                i
            }
        };
        Some(m.rows.add(i))
    }
}
#[inline(always)]
// Check the returned index without forming a reference before the null guard.
fn assert_index(i: usize, len: usize) {
    let _ = [(); usize::MAX][..len][i];
}
#[repr(C)]
pub struct Output {
    pub status: u16,
    pub percent: f64,
}
#[unsafe(no_mangle)]
/// # Safety
/// Synthetic state must keep all referenced arrays live, initialized and
/// immutable throughout. Require valid token and row slices, and for each
/// multi-row table a power-of-two capacity with aligned reverse usize indices
/// preceding mirrored controls in one allocation and an empty lane.
/// The output must be disjoint. Never construct State from a captured image.
pub unsafe fn spot_gate<'a>(
    out: &'a mut Output,
    s: &State,
    i: usize,
    _: usize,
    a: u64,
    b: u64,
    p: f64,
) -> &'a mut Output {
    unsafe {
        let k = std::slice::from_raw_parts(s.tokens, s.len)[i][0];
        'check: {
            if s.excluded.contains(&k) {
                break 'check;
            } else if let Some(row) = lookup::<3>(&s.routes, &k, 1, route) {
                let k2 = (*row)[2];
                if lookup::<20>(&s.assets, &k2, 19, asset).is_none() {
                    break 'check;
                }
                if a > 99_999_000 {
                    out.status = 0x100;
                    return out;
                }
            } else {
                let r = a as f64 / b as f64 - 1.;
                if !(p > r.abs() || (p < 1. && r > 0. && 1. / (1. - p) - 1. >= r)) {
                    let q = p * 100.;
                    out.status = 0x63;
                    out.percent = q;
                    return out;
                }
            };
            out.status = 0x1a2;
            return out;
        }
        out.status = 0x195;
        out
    }
}
