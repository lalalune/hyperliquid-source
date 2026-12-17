/// One search step after host-IP admission. Indices are local to this node.
#[derive(Debug, PartialEq, Eq)]
pub enum CollectionStep {
    Match(usize),
    LeafGap(usize),
    Descend { edge: usize, height: u64 },
}

/// Search the occupied keys in their stored order, using the original text.
/// The caller supplies a non-null node and follows the selected edge if needed.
pub fn collection_step(input: &[u8], keys: &[&[u8]], height: u64) -> CollectionStep {
    use std::cmp::Ordering;

    let mut edge = 0;
    for key in keys {
        match input.cmp(*key) {
            Ordering::Equal => return CollectionStep::Match(edge),
            Ordering::Less => break,
            Ordering::Greater => edge += 1,
        }
    }
    match height.checked_sub(1) {
        Some(height) => CollectionStep::Descend { edge, height },
        None => CollectionStep::LeafGap(edge),
    }
}
