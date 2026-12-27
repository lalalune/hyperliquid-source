//! Takes the state and the fill out of a simulated loan (0x3f10ac0). Type names are descriptions; sizes and offsets are the node's.
mod jem;
mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeMap;

/// Row of 176 bytes with a tag word. Only the size and the tag are known from the function; it is copied as a whole.
pub enum Fill { A([u64; 21]), B([u64; 21]) }
/// Rows of 40 bytes in a map, then three words (56 bytes).
pub struct State { pub rows: L1Map<u64, [u64; 4]>, pub rest: [u64; 3] }
/// 248 bytes: the fill, the new state, the key of the fill, the amount.
pub struct Simulated { pub fill: Fill, pub state: State, pub key: u64, pub amount: u64 }

/// Replaces the state, stores the fill under its key and returns the amount; an absent result changes nothing and returns 0.
#[unsafe(no_mangle)]
pub fn take_result(result: Option<Simulated>, state: &mut State, fills: &mut L1Map<u64, Fill>) -> u64 {
    let Some(result) = result else { return 0 };
    *state = result.state;
    fills.insert(result.key, result.fill);
    result.amount
}

// Other users of the same library code, so that it stays in functions of its own as in the node. No claim about the node.
#[unsafe(no_mangle)]
pub fn insert_fill(fills: &mut L1Map<u64, Fill>, key: u64, fill: Fill) -> bool { fills.insert(key, fill).is_some() }
#[unsafe(no_mangle)]
pub fn state_rows(rows: BTreeMap<u64, [u64; 4]>) -> Vec<(u64, [u64; 4])> { rows.into_iter().collect() }
