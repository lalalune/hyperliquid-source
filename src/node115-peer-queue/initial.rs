//! Initial fallback range at #115 0x2cc20ef.
use crate::selection::Key;
use std::collections::VecDeque;

/// Own a separate copy before the first shuffle. The caller keeps the
/// original range for later empty-queue retries.
#[inline]
pub fn collect_initial(keys: std::slice::Iter<'_, Key>) -> Vec<Key> {
    keys.copied().collect()
}

pub fn initial_queue(keys: &[Key]) -> VecDeque<Key> {
    collect_initial(keys.iter()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{draw::draw_with, refill::refill_and_draw};

    #[test]
    fn exact_size_and_independent_backing() {
        let source: Vec<_> = (0..=256u32).map(u32::to_le_bytes).collect();
        for n in 0..=source.len() {
            let mut queue = initial_queue(&source[..n]);
            assert_eq!(queue.capacity(), n);
            assert_eq!(queue.as_slices(), (&source[..n], &[][..]));
            if n != 0 {
                assert_ne!(queue.as_slices().0.as_ptr(), source.as_ptr());
                queue[0] = [255; 4];
                assert_eq!(source[0], [0; 4]);
            }
        }
    }

    #[test]
    fn first_pass_and_retry_use_same_ordered_range() {
        let keys = [[0; 4], [1; 4], [1; 4], [2; 4]];
        let mut queue = initial_queue(&keys);
        for key in keys {
            assert_eq!(draw_with(&mut queue, |r| *r.end()), Some(key));
        }
        assert_eq!(draw_with(&mut queue, |_| unreachable!()), None);
        assert_eq!(refill_and_draw(&mut queue, &keys, |_| 0), Some(keys[1]));
        assert_eq!(queue, [keys[2], keys[3], keys[0]]);
    }
}
