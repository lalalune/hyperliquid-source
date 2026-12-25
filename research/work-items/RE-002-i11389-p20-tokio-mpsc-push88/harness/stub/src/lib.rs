//! RE-002 #11389 (project-authored, MIT): the channel release of an 8-byte node #115 mpsc message stand-in, kept in their own crate
//! so that the channel's Arc<Chan<T, _>>::drop_slow is instantiated here and the harness binaries call it through the
//! GOT as #115 does. Not upstream source: only sizes, alignment and out-of-line drop glue are reproduced.
use tokio::sync::mpsc::UnboundedReceiver;

/// Drops a receiver here, so Arc<Chan<Box<u64>, _>>::drop_slow is instantiated in this crate.
#[inline(never)]
pub fn release8(rx: UnboundedReceiver<Box<u64>>) {
    drop(rx);
}
