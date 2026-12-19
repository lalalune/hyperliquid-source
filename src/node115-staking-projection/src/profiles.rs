//! Validator profile set in the #115 epoch projection.
mod consume;
mod drain;
pub use drain::DrainEvent;
pub mod submit;
pub mod vote;
use super::{short, storage, word, ProjectedRow};
pub use consume::{consume_profiles, ProfileSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// AL=1 at 0x390117d. The projection caller takes its assertion path.
    Duplicate,
    Empty,
    Vacant {
        leaf: u64,
        index: usize,
    },
}

/// Locate the insertion point of a projected record in a well-formed native
/// set. None indicates a local decoding failure. A null root has no height.
pub fn locate<'a>(
    header: &[u8; 24],
    row: ProjectedRow,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Option<Entry> {
    let mut addr = word(header, 0)?;
    if addr == 0 {
        return Some(Entry::Empty);
    }
    let mut height = word(header, 8)?;
    if height > 63 {
        return None;
    }
    let record = row.to_bytes();
    let mut expected_parent = 0u64;
    let mut expected_edge: Option<usize> = None;
    loop {
        let node = storage(&resolve, addr)?;
        if word(node, 0x210)? != expected_parent {
            return None;
        }
        if let Some(edge) = expected_edge {
            if short(node, 0x218)? != edge {
                return None;
            }
        }
        let count = short(node, 0x21a)?;
        if count > 11 {
            return None;
        }
        let mut index = 0;
        for key in node[..48 * count].chunks_exact(48) {
            // The two consecutive 20-byte memcmp calls have the same
            // ordering as one lexicographic comparison over their union.
            match row
                .total
                .cmp(&word(key, 0)?)
                .then_with(|| record[8..].cmp(&key[8..]))
            {
                core::cmp::Ordering::Less => break,
                core::cmp::Ordering::Equal => return Some(Entry::Duplicate),
                core::cmp::Ordering::Greater => index += 1,
            }
        }
        if height == 0 {
            return Some(Entry::Vacant { leaf: addr, index });
        }
        expected_parent = addr;
        expected_edge = Some(index);
        addr = word(node, 0x220 + 8 * index)?;
        height -= 1;
    }
}

#[test]
fn reject_invalid_node_views() {
    let mut header = [1; 24];
    let row = ProjectedRow {
        total: 0,
        first: [0; 20],
        second: [0; 20],
    };
    assert_eq!(locate(&header, row, |_| Some(&[0; 0x21b])), None);
    assert_eq!(locate(&header, row, |_| Some(&[0; 0x220])), None);
    header[8..16].fill(0);
    let mut node = [0; 0x220];
    node[0x21a] = 12;
    assert_eq!(locate(&header, row, |_| Some(&node)), None);
}
