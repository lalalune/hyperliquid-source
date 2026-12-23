// MIT. Compile the existing caller reconstruction with its concrete map.
extern crate self as node115_base;
#[path = "../../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
pub mod quorum_policy {
    include!("../../RE-001-node115-foundation-quorum-caller/caller.rs");
}
pub mod votes;
