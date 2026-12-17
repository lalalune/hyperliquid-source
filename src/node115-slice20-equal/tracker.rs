//! Local comparisons in the raw-signature tracker at #115 VA 0x5378220.
//! Inputs describe valid borrowed payloads after dispatch, without ownership
//! words or padding. Equality means the branch to 0x53786c0, which continues
//! searching and does not by itself establish a tracker hit.

/// Tag 56 selects table slot 36 at 0x922128, entering 0x5379190.
#[derive(Clone, Copy, Debug)]
pub struct Tag56<'a> {
    /// Record-relative pointer/count at +0x10/+0x18.
    pub first: &'a [[u8; 20]],
    /// Record-relative pointer/count at +0x28/+0x30.
    pub second: &'a [[u8; 20]],
    /// Full word at +0x38, compared before either slice.
    pub word: u64,
}

impl PartialEq for Tag56<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.word == other.word
            && super::records_equal(self.first, other.first)
            && super::records_equal(self.second, other.second)
    }
}

impl Eq for Tag56<'_> {}

#[cfg(test)]
mod tests {
    use super::Tag56;

    #[test]
    fn distinct_fields_and_full_word() {
        let a = [[1; 20], [2; 20]];
        let b = [[3; 20]];
        let left = Tag56 {
            first: &a,
            second: &b,
            word: 0,
        };
        assert_eq!(
            left,
            Tag56 {
                first: &[a[0], a[1]],
                second: &[b[0]],
                word: 0
            }
        );
        for bit in 0..64 {
            assert_ne!(
                left,
                Tag56 {
                    word: 1 << bit,
                    ..left
                }
            );
        }
        assert_ne!(
            left,
            Tag56 {
                first: &b,
                second: &a,
                ..left
            }
        );
        // Same concatenation, different split.
        assert_ne!(
            left,
            Tag56 {
                first: &a[..1],
                second: &[a[1], b[0]],
                ..left
            }
        );
    }

    #[test]
    fn both_counts_and_each_lane_matter() {
        let a = [[0; 20]; 3];
        for n in 0..=3 {
            for m in 0..=3 {
                let left = Tag56 {
                    first: &a[..n],
                    second: &a[..m],
                    word: u64::MAX,
                };
                assert_eq!(left, left);
                assert_eq!(left == Tag56 { first: &[], ..left }, n == 0);
                assert_eq!(
                    left == Tag56 {
                        second: &[],
                        ..left
                    },
                    m == 0
                );
                for i in 0..60 {
                    let mut changed = a;
                    changed[i / 20][i % 20] = 0x80;
                    assert_eq!(
                        left == Tag56 {
                            first: &changed[..n],
                            ..left
                        },
                        i >= n * 20
                    );
                    assert_eq!(
                        left == Tag56 {
                            second: &changed[..m],
                            ..left
                        },
                        i >= m * 20
                    );
                }
            }
        }
    }
}
