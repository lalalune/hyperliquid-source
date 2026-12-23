// SPDX-License-Identifier: MIT

use base::Iter;
use std::hint::black_box;

mod galloc {
    #[global_allocator]
    static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}
type Account = [u8; 20];
#[repr(C)]
pub struct State {
    share: f64,
    rest: [u64; 2],
    first: [u32; 3],
    marker: std::num::NonZeroU32,
    tail: [u32; 2],
}

#[inline(never)]
fn snapshot(rows: Iter<'_, Account, State>, equity: f64) -> Vec<(Account, f64)> {
    gather(Scaled(rows, &equity))
}
struct Scaled<'a>(Iter<'a, Account, State>, &'a f64);
impl Iterator for Scaled<'_> {
    type Item = (Account, f64);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, v)| {
            let amount = v.share * *self.1;
            (*k, amount)
        })
    }
    #[inline(always)]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
#[inline(never)]
fn gather(mut args: Scaled<'_>) -> Vec<(Account, f64)> {
    let Some((key, state)) = args.0.next() else {
        return Vec::new();
    };
    // Keep both inputs across allocation, as at 0x3dda349.
    let scale = args.1;
    let share = state.share;
    let factor = *scale;
    let mut row = (*key, share);
    // Capacity includes the row already removed from the iterator.
    let n = args.0.size_hint().0.saturating_add(1).max(4);
    let (base, _, cap) = Vec::<(Account, f64)>::with_capacity(n).into_raw_parts();
    row.1 *= factor;
    // SAFETY: the buffer has space for at least four rows. Initialize
    // slot zero before restoring the original pointer, capacity and
    // element type with length one. No other owner survives into_raw_parts.
    let mut out = unsafe {
        base.write(row);
        Vec::from_raw_parts(base, 1, cap)
    };
    append(&mut out, args);
    out
}
#[inline(never)]
fn advance<'a, V>(rows: &mut Iter<'a, Account, V>) -> Option<(&'a Account, &'a V)> {
    rows.next()
}
fn main() {
    black_box(gather as *const ());
    black_box(advance::<State> as *const ());
    black_box(reserve_large as fn(_, _));
    black_box(snapshot as fn(_, _) -> _);
}
#[repr(align(32))]
#[allow(dead_code)]
struct Wide([u8; 1025]);
#[inline(never)]
fn reserve_large(v: &mut Vec<Wide>, n: usize) {
    v.reserve(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn offsets() {
        type Pair = (Account, State);
        assert_eq!(size_of::<Pair>(), 72);
        assert_eq!(std::mem::offset_of!(Pair, 1), 24);
        assert_eq!(std::mem::offset_of!(State, marker), 36);
        assert_eq!(size_of::<(Account, f64)>(), 32);
        assert_eq!(std::mem::offset_of!((Account, f64), 1), 24);
    }

    fn state(share: f64) -> State {
        State {
            share,
            rest: [42; 2],
            first: [7; 3],
            marker: 1.try_into().unwrap(),
            tail: [0; 2],
        }
    }

    #[test]
    fn both_storage_arms() {
        for n in [0u8, 1, 2, 3, 4, 5, 11, 12, 31, 32, 64, 65, 128] {
            let mut ring = VecDeque::with_capacity(usize::from(n) + 1);
            let mut tree = BTreeMap::new();
            // Advance the head to the last slot before adding live rows.
            for _ in 0..ring.capacity() - 1 {
                ring.push_back(([255; 20], state(0.0)));
                ring.pop_front();
            }
            for k in 0..n {
                let share = f64::from(k) * 0.125;
                ring.push_back(([k; 20], state(share)));
                tree.insert([k; 20], state(share));
            }
            if n > 1 {
                assert!(!ring.as_slices().1.is_empty());
            }
            for equity in [-8.0, 0.0, 16.0] {
                for rows in [Iter::Small(ring.iter()), Iter::Large(tree.iter())] {
                    let out = snapshot(rows, equity);
                    assert_eq!(out.len(), n as usize);
                    assert_eq!(
                        out.capacity(),
                        if n == 0 { 0 } else { usize::from(n).max(4) }
                    );
                    for (i, (key, amount)) in out.into_iter().enumerate() {
                        assert_eq!(key, [i as u8; 20]);
                        assert_eq!(amount.to_bits(), (i as f64 * (equity / 8.0)).to_bits());
                    }
                }
            }
        }
    }
}

#[inline(always)]
fn append(out: &mut Vec<(Account, f64)>, iter: Scaled<'_>) {
    #[cfg(not(control))]
    out.extend(IntoIterator::into_iter(iter));
    #[cfg(control)]
    out.extend(iter);
}
