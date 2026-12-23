//! Upstream crate of the probe: the value type behind the Arc and one user of its destructor.
//! Because this crate already instantiates Arc<Inner>::drop_slow, the downstream crate calls that instance
//! through the GOT, as node 115 does at 0x51f01c0. Inner is a layout stand-in, not the node type.
use std::sync::Arc;

pub struct Inner(pub [u64; 4]);

#[inline(never)]
pub fn drop_arc(value: Arc<Inner>) { drop(value) }
