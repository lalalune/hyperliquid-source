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

/// Exit from the search following a local match at 0x53786c0.
/// All addresses are offsets in the supplied offline image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Search {
    /// 0x537890a, before the next two calls.
    Found(usize),
    /// 0x53787e0, including a null tree root.
    Miss,
    /// Non-tree representation. Pass this header and the query to 0x57fa7e0.
    Alternate(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchError {
    Image,
    MissingPayload(usize),
}

/// Look up the retained tag 95 query. The image starts at the tracker
/// record (R13). Resolve initialized tag 95 keys by record offset only
/// when ordered comparison needs them. The query remains caller-owned.
pub fn search_retained<'a>(
    image: &[u8],
    query: &super::tag95_order::Ordered,
    mut resolve: impl FnMut(usize) -> Option<&'a super::tag95_order::Ordered>,
) -> Result<Search, SearchError> {
    use SearchError::Image;
    use core::cmp::Ordering;
    let word = |i: usize| {
        image
            .get(i..)?
            .get(..8)?
            .try_into()
            .ok()
            .map(u64::from_le_bytes)
    };
    const HEADER: usize = 0xf0;
    if word(HEADER).ok_or(Image)? != 1 << 63 {
        return Ok(Search::Alternate(HEADER));
    }
    let mut node = word(HEADER + 8).ok_or(Image)? as usize;
    if node == 0 {
        return Ok(Search::Miss);
    }
    let mut height = word(HEADER + 16).ok_or(Image)?;
    // Valid nodes occupy distinct storage. Bound cycles in corrupt images.
    for _ in 0..=image.len() / 0xd1c {
        let length = image
            .get(node..)
            .and_then(|n| n.get(0xd1a..0xd1c))
            .ok_or(Image)?;
        let count = usize::from(u16::from_le_bytes(length.try_into().unwrap()));
        if count > 11 {
            return Err(Image);
        }
        let mut slot = 0;
        while slot < count {
            let key = node + 0x2c0 + slot * 0xf0;
            let tag = word(key).ok_or(Image)?;
            // The outer comparator uses signed order after unsigned subtraction.
            let rank = tag.checked_sub(20).unwrap_or(77) as i64;
            let order = (95_i64 - 20).cmp(&rank);
            let order = if order == Ordering::Equal {
                query.cmp(resolve(key).ok_or(SearchError::MissingPayload(key))?)
            } else {
                order
            };
            match order {
                Ordering::Equal => return Ok(Search::Found(key)),
                Ordering::Greater => slot += 1,
                Ordering::Less => break,
            }
        }
        if height == 0 {
            return Ok(Search::Miss);
        }
        height -= 1;
        node = word(node + 0xd20 + slot * 8).ok_or(Image)? as usize;
        if node == 0 {
            return Err(Image);
        }
    }
    Err(Image)
}

/// Join the two exits of the retained-key search. For alternate storage
/// the caller supplies the native queue corresponding to the image header.
/// Only the discriminant survives the branch at 0x53787d2.
pub fn contains_retained<'a>(
    image: &[u8],
    query: &super::queue::QueueKey,
    resolve: impl FnMut(usize) -> Option<&'a super::tag95_order::Ordered>,
    alternate: Option<&super::queue::Rows>,
) -> Result<bool, SearchError> {
    match search_retained(image, query.payload(), resolve)? {
        Search::Found(_) => Ok(true),
        Search::Miss => Ok(false),
        Search::Alternate(_) => {
            Ok(super::queue::search_queue(alternate.ok_or(SearchError::Image)?, query).is_ok())
        }
    }
}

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
