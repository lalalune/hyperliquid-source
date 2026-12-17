//! One pass through the peer queue at #115 0x2cc4930.
//! The empty route continues into separate caller logic.
use super::selection::Key;
use std::collections::VecDeque;
use std::ops::RangeInclusive;

/// Shuffle the entire remaining queue before removing its front key.
/// The callback supplies one index in each requested inclusive range.
/// The caller writes a returned key to its current-key field (+0x108).
pub fn draw_with(
    queue: &mut VecDeque<Key>,
    mut choose: impl FnMut(RangeInclusive<usize>) -> usize,
) -> Option<Key> {
    for end in (1..queue.len()).rev() {
        let other = choose(0..=end);
        queue.swap(end, other);
    }
    queue.pop_front()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_draw_sequence_over_wrapped_rings() {
        // Physical slots and conditional wrap from 0x2cc498d and 0x2cc4e3f.
        for cap in 1..=7 {
            for head in 0..cap {
                for len in 0..=cap {
                    for mut code in 0..(1..=len).product::<usize>() {
                        let mut q = VecDeque::with_capacity(cap);
                        for _ in 0..head {
                            q.push_back([0; 4]);
                            q.pop_front();
                        }
                        let slot = |i: usize| {
                            if head + i >= cap {
                                head + i - cap
                            } else {
                                head + i
                            }
                        };
                        let mut memory = vec![[0; 4]; cap];
                        for i in 0..len {
                            let key = [i as u8, 128, 255, !i as u8];
                            memory[slot(i)] = key;
                            q.push_back(key);
                        }
                        assert_eq!(q.as_slices().0.len(), len.min(cap - head));
                        let mut next = len;
                        let result = draw_with(&mut q, |bounds| {
                            next -= 1;
                            assert_eq!(bounds, 0..=next);
                            let index = code % (next + 1);
                            code /= next + 1;
                            memory.swap(slot(next), slot(index));
                            index
                        });
                        assert_eq!(next, len.min(1));
                        assert_eq!(result, (len != 0).then_some(memory[head]));
                        assert!(q.iter().copied().eq((1..len).map(|i| memory[slot(i)])));
                        assert_eq!(q.capacity(), cap);
                    }
                }
            }
        }
    }

    #[test]
    fn response_joins_prior_keys_before_repeated_draws() {
        use crate::{append_rows, selection::Rows};
        let mut q = VecDeque::from([[1; 4], [2; 4]]);
        let rows = VecDeque::from([
            ([2; 4], (0, true)),
            ([3; 4], (1, false)),
            ([4; 4], (2, true)),
        ]);
        assert_eq!(append_rows(&mut q, Rows::Ring(rows.iter())), Some(2));
        let mut indices = [0, 2, 1].into_iter();
        assert_eq!(draw_with(&mut q, |_| indices.next().unwrap()), Some([4; 4]));
        assert_eq!(q, [[2; 4], [2; 4], [1; 4]]);
        assert_eq!(draw_with(&mut q, |_| 0), Some([2; 4]));
        assert_eq!(q, [[1; 4], [2; 4]]);
    }

    #[test]
    #[should_panic]
    fn out_of_queue_index() {
        draw_with(&mut VecDeque::from([[1; 4], [2; 4]]), |_| 2);
    }
}
