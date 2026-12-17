//! Single admitted validator vote in #115 0x368b9d0.
//! The caller selects the entry and supplies storage and quorum operations.
pub mod store;
const TREE: u64 = 1 << 63;
pub type Records = [[u64; 4]; 2];
pub const REJECTED: Records = [[TREE + 1, 0, 0, 0], [0; 4]];

/// Operations on the selected pair at r13. Clones are owned by the
/// submission wrapper. A null root has no meaningful height.
pub trait Votes {
    fn quorum(&mut self, active_epoch: u64) -> bool;
    fn insert(&mut self, key: &[u8; 32]);
    fn records(&self) -> Records;
    fn clone_sequence(&mut self, second: bool) -> [u64; 4];
    fn clone_tree(&mut self, second: bool, root: u64, height: u64) -> [u64; 3];
}

/// For the single optional payload, select the records passed back to
/// submit_epoch. Admission includes active membership and entry lookup.
/// None denotes a malformed nonempty tree (native divergence).
pub fn update_vote<'a, V: Votes + 'a>(
    payload: &[u8; 33],
    active_epoch: u64,
    admit: impl FnOnce(&[u8; 32]) -> Option<(&'a mut bool, &'a mut V)>,
) -> Option<Records> {
    if payload[0] != 1 {
        return Some(REJECTED);
    }
    let key = payload[1..].try_into().unwrap();
    let Some((pending, votes)) = admit(key) else {
        return Some(REJECTED);
    };
    let eligible = *pending && !votes.quorum(active_epoch);
    votes.insert(key);
    if !eligible || !votes.quorum(active_epoch) {
        return Some(REJECTED);
    }
    *pending = false;
    let mut result = votes.records();
    for (i, entry) in result.iter_mut().enumerate() {
        let [tag, root, height, count] = *entry;
        *entry = if tag != TREE {
            votes.clone_sequence(i == 1)
        } else if count == 0 {
            [TREE, 0, 0, 0]
        } else {
            if root == 0 {
                return None;
            }
            let [address, depth, len] = votes.clone_tree(i == 1, root, height);
            [TREE, address, depth, len]
        };
    }
    Some(if result[0][0] == TREE + 1 {
        REJECTED
    } else {
        result
    })
}
