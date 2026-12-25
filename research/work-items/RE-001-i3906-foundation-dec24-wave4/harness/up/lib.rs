//! Stands in for the node's base crate: the map, and a use of the key queue. MIT.
//! The node calls `VecDeque::grow` through the GOT, so it comes from an upstream crate.
use std::collections::VecDeque;
pub type Hash = [u8; 32];
pub fn push(queue: &mut VecDeque<Hash>, key: Hash) {
    queue.push_back(key)
}
#[path = "../../../RE-012-node115-consensus-recent-insert/up/src/l1_map.rs"]
pub mod l1_map;
