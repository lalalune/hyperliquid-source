//! Promoted position storage at #115 VA 0x3cd286e.
//! Pointers in the supplied image are rebased to byte offsets, zero is null.
//! Requires valid ordered nodes and disjoint allocations. Bounds checks are
//! local safeguards, not a validator for arbitrary process images.

const COUNT: usize = 0x322;
const KEYS: usize = 0x2c8;
const CHILDREN: usize = 0x328;
const CAPACITY: usize = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    Occupied {
        node: usize,
        height: usize,
        slot: usize,
    },
    Vacant {
        leaf: usize,
        slot: usize,
    },
    NoRoot,
}

fn word(image: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        image.get(offset..)?.first_chunk().copied()?,
    ))
}

fn length(node: &[u8]) -> Option<usize> {
    let n = u16::from_le_bytes(*node.get(COUNT..)?.first_chunk()?) as usize;
    (n <= CAPACITY).then_some(n)
}

/// Search from the tree header (collection +8) after representation dispatch.
/// Missing storage or impossible counts return None. Only visited nodes matter.
pub fn search(image: &[u8], header: usize, key: u64) -> Option<Entry> {
    let tree = image.get(header..)?;
    let mut node = usize::try_from(word(tree, 0)?).ok()?;
    if node == 0 {
        return Some(Entry::NoRoot);
    }
    let mut height = usize::try_from(word(tree, 8)?).ok()?;
    if height >= image.len() / CHILDREN {
        return None;
    }
    loop {
        let data = image.get(node..)?;
        let count = length(data)?;
        let mut slot = 0;
        while slot < count {
            match key.cmp(&word(data, KEYS + slot * 8)?) {
                std::cmp::Ordering::Equal => return Some(Entry::Occupied { node, height, slot }),
                std::cmp::Ordering::Less => break,
                std::cmp::Ordering::Greater => slot += 1,
            }
        }
        if height == 0 {
            return Some(Entry::Vacant { leaf: node, slot });
        }
        node = usize::try_from(word(data, CHILDREN + slot * 8)?).ok()?;
        if node == 0 {
            return None;
        }
        height -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_path_is_distinct_from_vacancy() {
        let mut image = [0; 2048];
        assert_eq!(search(&image, 0, 3), Some(Entry::NoRoot));
        image[0] = 32;
        image[8] = 1;
        assert_eq!(search(&image, 0, 3), None);
        image[8] = 0;
        image[32 + COUNT] = 12;
        assert_eq!(search(&image, 0, 3), None);
        image[32 + COUNT] = 0;
        assert_eq!(search(&image[..32 + COUNT + 1], 0, 3), None);
        assert_eq!(
            search(&image, 0, 3),
            Some(Entry::Vacant { leaf: 32, slot: 0 })
        );
    }
}
