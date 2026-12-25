#![forbid(unsafe_code)]
//! Clean-room reconstruction of Node #115 `orderbook` FDE `0x237b930..0x237bbad` (637 B):
//! `<Vec<u64> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<u64, Filter<Copied<vec_deque::Iter<'_, u64>>, F>>>::from_iter`
//! where `F` is a 48-byte (`0x30 B`) `FnMut(&u64) -> bool` closure capturing a 6-word
//! order-filter context by value whose `<&mut F as FnMut<(&u64,)>>::call_mut` stays out-of-line
//! (`0x2427190` in Node #115, registered as `node115-fp-i3908-b12-assets-2427190`).

use std::collections::VecDeque;
use std::hint::black_box;

/// 48-byte (`0x30 B`) filter context matching the closure capture footprint
/// at `[rsi + 0x20 .. rsi + 0x50]` in Node #115 `0x237b930`.
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderFilterCtx {
    pub words: [u64; 6],
}

#[inline(never)]
pub fn mix_word(a: u64, b: u64) -> u64 {
    black_box(a ^ b)
}

/// Filters copied `u64` order IDs from a `VecDeque<u64>` into a `Vec<u64>` using
/// an out-of-line 48-byte `FnMut(&u64) -> bool` closure.
#[inline(never)]
pub fn filter_collect_order_ids(queue: &VecDeque<u64>, mut ctx: OrderFilterCtx) -> Vec<u64> {
    queue
        .iter()
        .copied()
        .filter(move |oid| {
            let mut acc = *oid;
            for i in 0..6 {
                acc = mix_word(acc, ctx.words[i]);
                if acc == 0 {
                    return false;
                }
            }
            ctx.words[0] = acc;
            ctx.words[1] = mix_word(acc, ctx.words[2]);
            ctx.words[3] = mix_word(ctx.words[1], ctx.words[4]);
            ctx.words[5] = mix_word(ctx.words[3], *oid);
            ctx.words[5] & 1 == 0
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_wrapped_ring_filter_collect() {
        assert_eq!(std::mem::size_of::<OrderFilterCtx>(), 48);

        let empty: VecDeque<u64> = VecDeque::new();
        let ctx = OrderFilterCtx { words: [1, 2, 3, 4, 5, 6] };
        assert!(filter_collect_order_ids(&empty, ctx.clone()).is_empty());

        // Exercise both contiguous slices of a wrapped VecDeque ring buffer.
        let mut q = VecDeque::with_capacity(8);
        for i in 10..16 {
            q.push_back(i);
        }
        assert_eq!(q.pop_front(), Some(10));
        assert_eq!(q.pop_front(), Some(11));
        for i in 16..20 {
            q.push_back(i);
        }
        let (s0, s1) = q.as_slices();
        assert!(!s0.is_empty() && !s1.is_empty());

        let out = filter_collect_order_ids(&q, ctx);
        // Deterministic replay check on exact same input + context.
        let out2 = filter_collect_order_ids(&q, OrderFilterCtx { words: [1, 2, 3, 4, 5, 6] });
        assert_eq!(out, out2);
        // Every output item must come from the input queue in order.
        let mut pos = 0usize;
        let flat: Vec<u64> = q.iter().copied().collect();
        for item in &out {
            let rel = flat[pos..].iter().position(|x| x == item).expect("subsequence");
            pos += rel + 1;
        }
    }

    #[test]
    fn growth_past_initial_four_element_alloc() {
        // Node #115 0x237b9db allocates 0x20 B (4 x u64) on the first match,
        // then calls RawVecInner::do_reserve_and_handle (0x231e050) on element 5+.
        let mut q = VecDeque::new();
        for i in 0..64u64 {
            q.push_back(i.wrapping_mul(2) | 0x100);
        }
        let out = filter_collect_order_ids(&q, OrderFilterCtx { words: [0, 0, 0, 0, 0, 0] });
        assert_eq!(out.len(), 64);
        assert_eq!(out[0], 0x100);
        assert_eq!(out[63], (63 * 2) | 0x100);
    }

    #[test]
    fn early_zero_short_circuit_rejects_all() {
        let mut q = VecDeque::new();
        q.push_back(42);
        q.push_back(42);
        let out = filter_collect_order_ids(&q, OrderFilterCtx { words: [42, 0, 0, 0, 0, 0] });
        assert!(out.is_empty());
    }
}
