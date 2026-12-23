// SPDX-License-Identifier: MIT
use node115_tree_next::{advance, Node, Outcome, State};

/// Stops outside the boolean result domain of the tree fold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldBoundary {
    SeparateDequePath,
    MissingParent,
    InvalidTag,
}

/// Project the tree arm of #115 0x422e280 after the selected sum is known.
/// None represents failure of that sum. The caller still consumes its private
/// iterator copy before inspecting the selected status, unless total overflows.
/// Requires the same arena invariants as advance. Panic sites return boundaries.
pub fn tree_weight_decision(
    nodes: &[Node],
    input: &State,
    selected: Option<u64>,
) -> Result<bool, FoldBoundary> {
    if input.words[0] == 2 {
        return Err(FoldBoundary::SeparateDequePath);
    }
    let mut cursor = input.clone();
    let mut total = 0u64;
    loop {
        match advance(nodes, &mut cursor) {
            Outcome::Item { node, index } => {
                let Some(sum) = total.checked_add(nodes[node].values[index]) else {
                    return Ok(false);
                };
                total = sum;
            }
            Outcome::Empty => {
                return Ok(selected.is_some_and(|sum| 2 * u128::from(total) < 3 * u128::from(sum)));
            }
            Outcome::ParentBoundary => return Err(FoldBoundary::MissingParent),
            Outcome::TagBoundary => return Err(FoldBoundary::InvalidTag),
        }
    }
}
