//! Queue state at #115 0x2cc4dbe, after the empty-route side effects.
use crate::{draw::draw_with, selection::Key};
use std::{collections::VecDeque, ops::RangeInclusive};

/// Discard any remaining entries, reset the physical head and copy the
/// fallback range. Try exactly one draw. None returns to the empty route
/// (including its side effects), so an empty source cannot spin here.
pub fn refill_and_draw(
    queue: &mut VecDeque<Key>,
    fallback: &[Key],
    choose: impl FnMut(RangeInclusive<usize>) -> usize,
) -> Option<Key> {
    queue.clear();
    // Reuse the empty allocation with head zero even after a wrapped pop.
    *queue = Vec::from(std::mem::take(queue)).into();
    queue.extend(fallback.iter().copied());
    draw_with(queue, choose)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sampler::Sampler;

    #[test]
    fn all_heads_reset_and_reuse_storage() {
        for cap in 1..=16 {
            for head in 0..cap {
                for count in 0..=cap + 1 {
                    let mut queue = VecDeque::with_capacity(cap);
                    let base = queue.as_slices().0.as_ptr();
                    for _ in 0..head {
                        queue.push_back([0; 4]);
                        queue.pop_front();
                    }
                    queue.extend(std::iter::repeat_n([255; 4], cap));
                    let keys: Vec<_> = (0..count).map(|i| [i as u8 % 3, 0, 128, 255]).collect();
                    let mut end = count;
                    let picked = refill_and_draw(&mut queue, &keys, |range| {
                        end -= 1;
                        assert_eq!(range, 0..=end);
                        end
                    });
                    assert_eq!(end, count.min(1));
                    assert_eq!(picked, keys.first().copied());
                    assert_eq!(queue.as_slices(), (&keys[count.min(1)..], &[][..]));
                    if count <= cap {
                        assert_eq!(queue.capacity(), cap);
                        queue.push_back([0; 4]);
                        assert_eq!(
                            queue.as_slices().0.as_ptr(),
                            base.wrapping_add(usize::from(count > 0 && cap > 1))
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn empty_retry_then_sample_from_replacement() {
        let mut queue = VecDeque::new();
        let mut sampler = Sampler::new([0; 64], 60, |_| panic!("extra draw"));
        let mut choose = |range| sampler.sample(range);
        assert_eq!(refill_and_draw(&mut queue, &[], &mut choose), None);
        let keys = [[1; 4], [2; 4], [3; 4]];
        assert_eq!(
            refill_and_draw(&mut queue, &keys, &mut choose),
            Some(keys[1])
        );
        assert_eq!(queue, [keys[2], keys[0]]);
        assert_eq!(keys[0], [1; 4]);
    }
}
