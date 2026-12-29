// SPDX-License-Identifier: MIT
// Compile two users of each history row where the row type is defined.
// These are monomorphization probes. No consumer is called at runtime.
use std::collections::{BTreeMap, VecDeque};

macro_rules! consumers {
    ($digest:ty, $push:ident, $tree:ident) => {
        #[cfg(queue)]
        #[inline(never)]
        pub fn $push(q: &mut VecDeque<(u64, $digest)>, row: (u64, $digest)) {
            q.push_back(row);
        }

        #[cfg(tree)]
        #[inline(never)]
        pub fn $tree(q: VecDeque<(u64, $digest)>) -> BTreeMap<u64, $digest> {
            q.into_iter().collect()
        }
    };
}

consumers!(Raw, push_raw, tree_raw);
consumers!(Linked, push_linked, tree_linked);
