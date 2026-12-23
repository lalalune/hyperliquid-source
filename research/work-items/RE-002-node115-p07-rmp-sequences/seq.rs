//! Map fields of the node state written as rmp-serde sequences of pairs (vendored-crates part p07).
use super::*;
/// Spot deploy state: canonical deployer of each token name (field name from its registered writer 0x293c6a0).
#[derive(Ser)] pub struct CanonicalDeployers { pub token_name_to_canonical_deployer: L1Map<trackers::TokenName, User> }
pub fn run() { all::<CanonicalDeployers>(); }
