//! Second users of shared generic functions, so that no caller absorbs them. A build device, no claim about the node.
use l1::*;
use std::hint::black_box;

#[inline(never)]
fn agents(state: &Exchange, user: &Address) -> bool {
    state.agents.get(user).is_some() ^ state.users.get(user).is_some() ^ state.vaults.contains(user)
}

pub fn keep() {
    black_box(agents as *const ());
}
