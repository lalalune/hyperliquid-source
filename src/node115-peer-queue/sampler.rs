//! Inclusive queue index sampling from supplied blocks (#115 0x2933eb0).
//! No entropy or generator implementation. The refill callback must supply
//! all 64 new words whenever the previous block is consumed.
use std::ops::RangeInclusive;

pub struct Sampler<F> {
    words: [u32; 64],
    cursor: usize,
    refill: F,
}

impl<F: FnMut(&mut [u32; 64])> Sampler<F> {
    /// Resume at a word offset in an existing block. Offset 64 means empty.
    pub fn new(words: [u32; 64], cursor: usize, refill: F) -> Self {
        assert!(cursor <= words.len());
        Self {
            words,
            cursor,
            refill,
        }
    }

    fn word(&mut self) -> u32 {
        if self.cursor == self.words.len() {
            (self.refill)(&mut self.words);
            self.cursor = 0;
        }
        let word = self.words[self.cursor];
        self.cursor += 1;
        word
    }

    fn pair(&mut self) -> u64 {
        let low = self.word() as u64;
        low | ((self.word() as u64) << 32)
    }

    /// Pass as the callback to draw_with. Rejected pairs are consumed.
    /// Supply fresh inclusive bounds, as constructed by the queue loop.
    pub fn sample(&mut self, bounds: RangeInclusive<usize>) -> usize {
        let (lo, hi) = bounds.into_inner();
        let width = hi
            .checked_sub(lo)
            .expect("cannot sample empty range")
            .wrapping_add(1);
        if width == 0 {
            return self.pair() as usize;
        }
        if width == 1 {
            // The sole value needs no entropy. The rejection limit below
            // would discard half of all pairs, and a refill stream of
            // high pairs would never produce the forced result.
            return lo;
        }
        let limit = (width << width.leading_zeros()) - 1;
        loop {
            let product = u128::from(self.pair()) * width as u128;
            if product as u64 <= limit as u64 {
                return lo + (product >> 64) as usize;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::draw::draw_with;
    use std::collections::VecDeque;

    #[test]
    fn rejection_at_exact_threshold_then_cross_block() {
        let mut block = [0; 64];
        // Width two, low product equals 2^63, one above the accepted limit.
        block[62] = 1 << 30;
        block[63] = 0x12345678;
        let mut s = Sampler::new(block, 61, |words| {
            words.fill(0);
            words[0] = 0x80000000;
        });
        assert_eq!(s.sample(7..=8), 8);
        assert_eq!(s.cursor, 1);
        assert_eq!(s.sample(7..=8), 7);
        assert_eq!(s.cursor, 3);
    }

    #[test]
    fn full_width_keeps_straddling_low_word() {
        let mut block = [0; 64];
        block[63] = 0xabcdef01;
        let mut s = Sampler::new(block, 63, |words| words.fill(0x12345678));
        assert_eq!(s.sample(0..=usize::MAX), 0x12345678abcdef01);
        assert_eq!(s.cursor, 1);
    }

    #[test]
    fn shuffle_consumes_only_required_pairs() {
        let mut q = VecDeque::from([[1; 4], [2; 4], [3; 4]]);
        let mut s = Sampler::new([0; 64], 64, |words| {
            words.fill(0);
            words[1] = 0x80000000; // width 3 -> 1
        });
        assert_eq!(draw_with(&mut q, |r| s.sample(r)), Some([3; 4]));
        assert_eq!(q, [[1; 4], [2; 4]]);
        assert_eq!(s.cursor, 4);
        assert_eq!(draw_with(&mut q, |r| s.sample(r)), Some([2; 4]));
        assert_eq!(draw_with(&mut q, |r| s.sample(r)), Some([1; 4]));
        assert_eq!(draw_with(&mut q, |r| s.sample(r)), None);
        assert_eq!(s.cursor, 6);
    }

    #[test]
    fn singleton_range_needs_no_entropy() {
        // An all-ones pair has product low u64::MAX, above the width-one
        // rejection limit 2^63 - 1, so it would be rejected forever.
        let mut s = Sampler::new([u32::MAX; 64], 64, |_| panic!("unexpected refill"));
        assert_eq!(s.sample(7..=7), 7);
        assert_eq!(s.cursor, 64);
    }

    #[test]
    #[should_panic(expected = "cannot sample empty range")]
    fn reversed_range_fails_before_refill() {
        let mut s = Sampler::new([0; 64], 64, |_| panic!("unexpected refill"));
        s.sample(RangeInclusive::new(5, 4));
    }
}
