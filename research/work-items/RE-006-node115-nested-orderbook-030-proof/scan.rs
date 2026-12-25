//! Packet-only adapter for the first search loop. All inputs are logical values.
use node115_cursor_search::{Node, search};

#[derive(Debug, PartialEq)]
enum Outcome {
    Bypass,
    Exhausted,
    Miss(u64),
    MultiplyOverflow,
    AddOverflow,
    InvalidTree,
}

fn scan(tag: u64, end: u64, group: u64, root: Option<&Node<'_>>, height: u64) -> Outcome {
    use Outcome::*;
    if tag != 1 << 63 {
        return Bypass;
    }
    for index in 0..end {
        let Some(base) = group.checked_mul(10_000) else {
            return MultiplyOverflow;
        };
        let Some(key) = base.checked_add(index) else {
            return AddOverflow;
        };
        if root.is_none() {
            return Miss(key);
        }
        let Some(cursor) = search(root, height, key) else {
            return InvalidTree;
        };
        if !cursor.found {
            return Miss(key);
        }
    }
    Exhausted
}

#[cfg(test)]
mod tests {
    use super::{Outcome::*, *};
    const TAG: u64 = 1 << 63;

    #[test]
    fn gate_and_key_checks_precede_null_root() {
        for tag in [0, TAG - 1, TAG + 1, u64::MAX] {
            assert_eq!(scan(tag, 1, u64::MAX, None, 0), Bypass);
        }
        assert_eq!(scan(TAG, 0, u64::MAX, None, 0), Exhausted);
        assert_eq!(scan(TAG, 1, u64::MAX / 10000 + 1, None, 0), MultiplyOverflow);
        assert_eq!(scan(TAG, 1, 7, None, 99), Miss(70000));
    }

    #[test]
    fn leaf_then_internal_hit_before_right_miss() {
        let left = Node::new(&[70000], &[None; 2]).unwrap();
        let right = Node::new(&[70003], &[None; 2]).unwrap();
        let links = [Some(&left), Some(&right)];
        let root = Node::new(&[70001], &links).unwrap();
        assert_eq!(scan(TAG, 2, 7, Some(&root), 1), Exhausted);
        assert_eq!(scan(TAG, 4, 7, Some(&root), 1), Miss(70002));
        assert_eq!(scan(TAG, 1, 7, Some(&root), 0), Miss(70000));
        assert_eq!(scan(TAG, 1, 7, Some(&right), 1), InvalidTree);
    }
}
