// SPDX-License-Identifier: MIT
// RE-008 #3926. Replace the share rule in the vote quorum probe.
// Adapted from src/node115-stake-count-gate/member_count.rs.
#[inline(never)]
pub fn share_has_quorum(rule: &Share, all: &&BTreeSet<Address>, voters: &BTreeSet<Address>) -> bool {
    if rule.0 == 0.0 {
        return true;
    }
    let n: u64 = voters
        .iter()
        .copied()
        .map(|key| u64::from(all.contains(&key)))
        .sum();
    (n as f64) > rule.0 * all.len() as f64
}
