// SPDX-License-Identifier: MIT
//! Owned companion to the pinned flat value library, node #115 0x50f95f0.
//! Build against node115_rpc_flat_materializer. No native pointers or ABI.
#![forbid(unsafe_code)]

use node115_rpc_flat_materializer::{RingView, SearchResult};

/// Acquire one owned handle per reached hit, including aliases. A miss
/// releases the prefix in query order. A successful vector belongs to the
/// caller. The supplied acquisition maps a valid stored word to a handle;
/// its destructor supplies the release operation.
///
/// As with the native collector, acquisition and final release are separate
/// boundaries. During unwind Rust drop glue owns the unvisited suffix.
pub fn materialize_owned<H>(
    view: &RingView<'_>,
    queries: &[[u8; 32]],
    mut acquire: impl FnMut(u64) -> H,
) -> Option<Vec<H>> {
    let mut prefix = Vec::new();
    for key in queries {
        match view.search(key) {
            SearchResult::Found { value, .. } => prefix.push(acquire(value)),
            SearchResult::Missing { .. } => {
                for handle in prefix {
                    drop(handle);
                }
                return None;
            }
        }
    }
    Some(prefix)
}
