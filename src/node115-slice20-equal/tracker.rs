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
    resolve: impl FnMut(usize) -> Option<&'a super::tag95_order::Ordered>,
) -> Result<Search, SearchError> {
    Ok(match search_at(image, 0, query, resolve)? {
        Located::Tree { key, .. } => Search::Found(key),
        Located::Alternate(header) => Search::Alternate(header),
        Located::Miss => Search::Miss,
    })
}

enum Located {
    Tree { key: usize, value: usize },
    Alternate(usize),
    Miss,
}

fn search_at<'a>(
    image: &[u8],
    record: usize,
    query: &super::tag95_order::Ordered,
    mut resolve: impl FnMut(usize) -> Option<&'a super::tag95_order::Ordered>,
) -> Result<Located, SearchError> {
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
    let header = record + 0xf0;
    if word(header).ok_or(Image)? != 1 << 63 {
        return Ok(Located::Alternate(header));
    }
    let mut node = word(header + 8).ok_or(Image)? as usize;
    if node == 0 {
        return Ok(Located::Miss);
    }
    let mut height = word(header + 16).ok_or(Image)?;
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
                Ordering::Equal => {
                    return Ok(Located::Tree {
                        key,
                        value: node + slot * 64,
                    });
                }
                Ordering::Greater => slot += 1,
                Ordering::Less => break,
            }
        }
        if height == 0 {
            return Ok(Located::Miss);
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

/// Locate the outer unit-key record read at 0x5378541 and reacquired
/// at 0x537890a. The image starts at the second caller argument. All
/// pointers (including those in the inner tree) are image offsets.
pub fn tracker_record(image: &[u8]) -> Result<Option<usize>, SearchError> {
    use SearchError::Image;
    let word = |at: usize| -> Result<usize, SearchError> {
        let bytes = image.get(at..).and_then(|s| s.first_chunk()).ok_or(Image)?;
        Ok(usize::from_le_bytes(*bytes))
    };
    let capacity = word(0x18)?;
    let base = word(0x20)?;
    let record = if capacity == 1 << 63 {
        if base == 0 {
            return Ok(None);
        }
        let mut height = word(0x28)?;
        let mut node = base;
        // Each descent must have room for a distinct internal node.
        if height > image.len() / 0xbc0 {
            return Err(Image);
        }
        loop {
            let bytes = image
                .get(node..)
                .and_then(|s| s.get(0xbba..0xbbc))
                .ok_or(Image)?;
            match u16::from_le_bytes(bytes.try_into().unwrap()) {
                0 if height == 0 => return Ok(None),
                0 => {
                    node = word(node + 0xbc0)?;
                    if node == 0 {
                        return Err(Image);
                    }
                    height -= 1;
                }
                1..=11 => break node,
                _ => return Err(Image),
            }
        }
    } else {
        let len = word(0x30)?;
        if len == 0 {
            return Ok(None);
        }
        let head = word(0x28)?;
        if head >= capacity || len > capacity || base == 0 {
            return Err(Image);
        }
        // Equal unit keys select the last contiguous element or the
        // first element of the second slice when the queue wraps.
        let slot = if len > capacity - head {
            0
        } else {
            head + (len - 1)
        };
        base.checked_add(slot.checked_mul(0x110).ok_or(Image)?)
            .ok_or(Image)?
    };
    image
        .get(record..)
        .and_then(|s| s.get(..0x110))
        .ok_or(Image)?;
    Ok(Some(record))
}

/// After local equality with the selected record, follow the retained
/// search through the occupied outer entry. A miss goes to 0x53787e0.
/// The supplied queue corresponds to the selected record's +0xf0 header.
pub fn retained_hit<'a>(
    image: &[u8],
    query: &super::queue::QueueKey,
    resolve: impl FnMut(usize) -> Option<&'a super::tag95_order::Ordered>,
    alternate: Option<&super::queue::Rows>,
) -> Result<Option<usize>, SearchError> {
    Ok(occupied(image, query, resolve, alternate)?.map(|(record, _)| record))
}

enum Value {
    Image(usize),
    Row(usize),
}

// The second lookup uses the same ordering on a cloned key. Reuse
// the occupied position for stable maps and pure payload resolution.
fn occupied<'a>(
    image: &[u8],
    query: &super::queue::QueueKey,
    resolve: impl FnMut(usize) -> Option<&'a super::tag95_order::Ordered>,
    alternate: Option<&super::queue::Rows>,
) -> Result<Option<(usize, Value)>, SearchError> {
    let Some(record) = tracker_record(image)? else {
        return Ok(None);
    };
    let value = match search_at(image, record, query.payload(), resolve)? {
        Located::Tree { value, .. } => Value::Image(value),
        Located::Miss => return Ok(None),
        Located::Alternate(_) => {
            let Ok(index) = super::queue::search_queue(alternate.ok_or(SearchError::Image)?, query)
            else {
                return Ok(None);
            };
            Value::Row(index)
        }
    };
    Ok(Some((record, value)))
}

/// Caller input at stack +0x1d0. The flag at +0x110 selects the width.
pub enum Identifier {
    Short([u8; 20]),
    Long([u8; 32]),
}

/// Operations outside the caller projection. Implementations can carry
/// the three additional predicate arguments and separate backing stores.
pub trait IdentifierOps {
    /// 0x5373ab0
    /// Use [crate::identifier_check::check] to project both collection inputs.
    fn check(&mut self, pair: &[u8; 64]) -> bool;
    /// 0x4dd7410
    fn short(&mut self, header: &mut [u8; 32], key: [u8; 20]);
    /// 0x4dd0ad0
    fn long(&mut self, header: &mut [u8; 32], key: [u8; 32]);
}

/// Follow the occupied entry (0x4da6910) through the update at 0x5378af7.
/// None means an earlier miss. True reaches replacement at 0x5378b27,
/// false branches to 0x5379d60. As for retained_hit, start after local
/// equality. Callbacks model the callees, including their external state.
pub fn update_retained<'a>(
    image: &mut [u8],
    query: &super::queue::QueueKey,
    resolve: impl FnMut(usize) -> Option<&'a super::tag95_order::Ordered>,
    alternate: Option<&mut super::queue::Rows>,
    id: Identifier,
    ops: &mut impl IdentifierOps,
) -> Result<Option<bool>, SearchError> {
    let Some((record, value)) = occupied(image, query, resolve, alternate.as_deref())? else {
        return Ok(None);
    };
    // Only the low dword is tested, even though keys have a word tag.
    let pending = image[record..record + 4] == 0x86_u32.to_le_bytes();
    let pair: &mut [u8; 64] = match value {
        Value::Image(at) => image
            .get_mut(at..)
            .and_then(|s| s.first_chunk_mut())
            .ok_or(SearchError::Image)?,
        Value::Row(index) => {
            &mut alternate
                .and_then(|q| q.get_mut(index))
                .ok_or(SearchError::Image)?
                .value
        }
    };
    let already = !pending || ops.check(pair);
    match id {
        Identifier::Short(key) => ops.short(pair.last_chunk_mut().unwrap(), key),
        Identifier::Long(key) => ops.long(pair.first_chunk_mut().unwrap(), key),
    }
    Ok(Some(!already && ops.check(pair)))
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
