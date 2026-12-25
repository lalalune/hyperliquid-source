use super::{Listing, Node, PathTree, replica_file};

/// Only the outer open failure escapes directly. A failed per-replica
/// lookup or measurement still uses one of the five attempts.
#[derive(Debug, PartialEq, Eq)]
pub enum HeightError<E> {
    Open(E),
    NoHeight,
}

impl Node {
    // This is a consuming cursor. No insertion or rebalancing follows.
    // An exhausted right child exposes the separator immediately to its left.
    fn take_last(&mut self) -> Option<String> {
        if let Some(right) = self.children.last_mut() {
            if let Some(path) = right.take_last() {
                return Some(path);
            }
            self.children.pop();
        }
        self.keys.pop()
    }

    // The remaining prefix is consumed from the other end at 0x543db95.
    fn drain_forward(self) {
        let mut children = self.children.into_iter();
        for path in self.keys {
            if let Some(left) = children.next() {
                left.drain_forward();
            }
            drop(path);
        }
        if let Some(last) = children.next() {
            last.drain_forward();
        }
    }
}

/// Reconstruct the ordinary result path of #115 startup at 0x595b1a0.
/// Supply admitted path trees and the filename/count operation. The latter
/// receives the full selected file path only after both lookups succeed.
pub fn replica_end_height<E>(
    root: &str,
    mut list: impl FnMut(Listing, &str) -> Result<PathTree, E>,
    mut measure: impl FnMut(&str) -> Result<u64, E>,
) -> Result<u64, HeightError<E>> {
    let tree = list(Listing::Directories, root).map_err(HeightError::Open)?;
    let attempts = tree.len().min(5);
    let mut results = Vec::with_capacity(attempts);
    let mut cursor = tree.root;
    for _ in 0..attempts {
        let replica = cursor
            .as_mut()
            .and_then(Node::take_last)
            .expect("tree count");
        let result = replica_file(&replica, &mut list).map(|file| measure(&file));
        results.push(result);
    }
    // Unsampled paths are released without invoking either callback.
    if let Some(prefix) = cursor {
        prefix.drain_forward();
    }
    results
        .iter()
        .filter_map(|row| match row {
            Ok(Ok(height)) => Some(*height),
            _ => None,
        })
        .max()
        .ok_or(HeightError::NoHeight)
}
