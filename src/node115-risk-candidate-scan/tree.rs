//! Tree alternative of the position row collector at #115 VA 0x2f06444.
use super::{rows::project, Row};

fn word(node: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        node.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn short(node: &[u8], offset: usize) -> Option<usize> {
    Some(u16::from_le_bytes(node.get(offset..offset + 2)?.try_into().ok()?) as usize)
}

/// Resolve the tree descriptor's root, height and count (+8, +16, +24).
/// Addresses are opaque keys for a caller-supplied offline snapshot.
/// Missing nodes and inconsistent links fail locally. No key sorting.
pub fn tree_rows<'a>(
    root: u64,
    height: usize,
    count: usize,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Option<Vec<Row>> {
    if root == 0 || count == 0 {
        return Some(Vec::new());
    }
    // A populated balanced tree with h edges has at least 2^h leaves.
    if height > count.ilog2() as usize {
        return None;
    }
    let mut entries = Vec::new();
    let mut stack = vec![(root, height, 0)];
    while let Some((address, level, edge)) = stack.pop() {
        let node = resolve(address)?;
        let len = short(node, 0x1c2)?;
        if !(1..=11).contains(&len) {
            return None;
        }
        // Returning from child i visits separator i before child i+1.
        if edge != 0 {
            let index = edge - 1;
            let key = word(node, 0x168 + index * 8)?;
            let value = node.get(index * 32..edge * 32)?.try_into().ok()?;
            entries.push((key, value));
            if entries.len() == count {
                return Some(project(entries.into_iter()));
            }
        }
        if edge < len {
            stack.push((address, level, edge + 1));
        }
        if level != 0 {
            let child = word(node, 0x1c8 + edge * 8)?;
            if child == 0 {
                return None;
            }
            let next = resolve(child)?;
            if word(next, 0x160)? != address || short(next, 0x1c0)? != edge {
                return None;
            }
            stack.push((child, level - 1, 0));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_root_and_count_limits() {
        assert!(tree_rows(0, 99, 12, |_| panic!()).unwrap().is_empty());
        let mut leaf = [0; 0x1c8];
        leaf[0x1c2] = 2;
        leaf[0x168] = 7;
        leaf[0x170] = 9;
        let rows = tree_rows(1, 0, 1, |_| Some(&leaf)).unwrap();
        assert_eq!((rows.len(), rows[0].lower, rows[0].tag), (1, 7, 0));
        assert!(tree_rows(1, 0, 3, |_| Some(&leaf)).is_none());
        assert!(tree_rows(1, 0, 1, |_| Some(&leaf[..0x1c3])).is_none());
        leaf[0x1c2] = 12;
        assert!(tree_rows(1, 0, 1, |_| Some(&leaf)).is_none());
    }
}
