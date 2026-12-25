// Exercise Debug for an enum reference, preserving the same method pointer type.
#[path = "../RE-008-node115-consensus-stage-debug-forwarder/harness/cnlib/src/lib.rs"]
mod stage;
use std::fmt::{Debug, Formatter, Result};
type Item = stage::ConsensusStage;

#[no_mangle]
pub fn stage_debug(entry: &&Item, out: &mut Formatter<'_>) -> Result {
    <&Item as Debug>::fmt(entry, out)
}
