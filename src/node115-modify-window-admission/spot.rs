//! Spot lookup in #115 transfer amount selection, after default resolution.
use std::collections::VecDeque;

/// Logical projection of a valid node. Native keys and values are separate.
/// Internal nodes have one more child than entry. Leaves have none.
pub struct Node<'a> {
    pub entries: &'a [[u64; 4]],
    pub children: &'a [Node<'a>],
}

/// Rows contain token, the two amount operands and an unobserved qword.
/// Keys must be strictly increasing in logical order.
pub enum Spot<'a> {
    Deque(&'a VecDeque<[u64; 4]>),
    Tree(Option<&'a Node<'a>>),
}

impl Spot<'_> {
    /// Supplies the spot callback to amount::available.
    pub fn pair(&self, token: u64) -> Option<[u64; 2]> {
        let entry = match self {
            Self::Deque(rows) => rows.get(search(rows, &token).ok()?)?,
            Self::Tree(root) => {
                let mut node = (*root)?;
                loop {
                    let i = node.entries.partition_point(|row| row[0] < token);
                    if let Some(row) = node.entries.get(i).filter(|row| row[0] == token) {
                        break row;
                    }
                    node = node.children.get(i)?;
                }
            }
        };
        Some([entry[1], entry[2]])
    }
}

/// Logical index from the helper called at 0x5588b3f.
#[inline(never)]
pub fn search(rows: &VecDeque<[u64; 4]>, token: &u64) -> Result<usize, usize> {
    rows.binary_search_by(|row| row[0].cmp(token))
}
