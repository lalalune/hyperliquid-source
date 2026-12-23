// SPDX-License-Identifier: MIT
// Standalone model of the observed 32-byte search key.
use std::collections::BTreeSet;
type Selection = BTreeSet<Ranked>;

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
struct Score(u64);

impl Ord for Score {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let rank = |x: u64| if (x as i64) < 0 { !x } else { x | (1 << 63) };
        rank(self.0).cmp(&rank(other.0))
    }
}
impl PartialOrd for Score {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[repr(C)]
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Debug)]
pub struct Ranked(Score, [u8; 20]);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_batches_agree_with_sorted_collection() {
        assert_eq!(std::mem::size_of::<Ranked>(), 32);
        assert_eq!(std::mem::offset_of!(Ranked, 1), 8);
        // Signed NaN payloads, infinities, subnormals and both zero encodings.
        let words = [
            u64::MAX,
            0xfff8_0000_0000_0001,
            0xfff0_0000_0000_0000,
            (1_u64 << 63) + 1,
            1_u64 << 63,
            0,
            1,
            0x7ff0_0000_0000_0000,
            0x7ff8_0000_0000_0001,
            i64::MAX as u64,
        ];
        let mut expected = Vec::new();
        for w in words {
            expected.push(Ranked(Score(w), [0; 20]));
            for i in (0..20).rev() {
                let mut a = [0; 20];
                a[i] = 255;
                expected.push(Ranked(Score(w), a));
            }
        }
        for n in [0, 1, 2, 20, 21, 64, 65, expected.len()] {
            let rows = &expected[..n];
            let mut set = Selection::new();
            for batch in rows.rchunks(7) {
                set.extend(batch.iter().rev().copied());
                set.extend(batch.iter().copied());
            }
            let sorted: Selection = rows.iter().rev().copied().collect();
            assert_eq!(set, sorted);
            assert_eq!(set.into_iter().collect::<Vec<_>>(), rows);
        }
    }
}
