//! Stand-in for node 115's base crate (MIT): map readers keyed by Chain and AwsName, in a unit whose serde_json errors are also unwrapped.
use global_constants::{AwsName, Chain};
use std::collections::BTreeMap;

pub type ByChain = BTreeMap<Chain, String>;
pub type ByAws = BTreeMap<AwsName, String>;

#[inline(never)]
pub fn chain_json(s: &str) -> serde_json::Result<ByChain> {
    serde_json::from_str(s)
}
#[inline(never)]
pub fn aws_json(s: &str) -> serde_json::Result<ByAws> {
    serde_json::from_str(s)
}
/// Build device: see global_constants::unwrap_unit.
#[inline(never)]
pub fn json_company(r: serde_json::Result<u64>) -> u64 {
    global_constants::unwrap_unit(r)
}
