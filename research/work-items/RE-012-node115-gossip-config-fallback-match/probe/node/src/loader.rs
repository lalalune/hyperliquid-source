//! Stand-in for the loader `0x5644fd0`. Only its signature matters.
use std::{hint::black_box, sync::Arc};

use crate::gossip_config::ReloadableGossipConfig;
use base::{Chain, NodeError};

#[inline(never)]
pub fn load(chain: Chain, path: Option<String>) -> Result<Arc<ReloadableGossipConfig>, NodeError> {
    let load: fn(Chain, &Option<String>) -> Result<Arc<ReloadableGossipConfig>, NodeError> =
        black_box(|chain, _| Err(base::error(chain as u64)));
    load(chain, &path)
}
