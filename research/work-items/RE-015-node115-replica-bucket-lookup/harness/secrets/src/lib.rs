//! Clean-room rebuild of node 115 FDE 0x154aa00 (483 B): the name-gated replica-bucket lookup.
//! STATIC_CONFIG comes from the RE-015 cgu-order harness crate. ApiSecrets is a 448-byte stand-in whose only
//! modelled field is the optional map at offset 0 (RE-001 foundation-settings layout); the rest is padding.
use std::collections::BTreeMap;
use std::sync::LazyLock;

use global_constants::{AwsName, STATIC_CONFIG};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum BucketKey { Zero, One, Two, Three }

pub struct ApiSecrets {
    pub replica_buckets: Option<BTreeMap<BucketKey, String>>,
    pub rest: [u64; 52],
}

pub static API_SECRETS: LazyLock<ApiSecrets> = LazyLock::new(|| ApiSecrets { replica_buckets: std::hint::black_box(None), rest: [0; 52] });

#[inline(never)]
pub fn replica_bucket() -> Option<String> {
    let key = match STATIC_CONFIG.aws_name {
        AwsName::NodeTestnet => BucketKey::Two,
        AwsName::Ee => BucketKey::Three,
        _ => return None,
    };
    API_SECRETS.replica_buckets.as_ref()?.get(&key).cloned()
}
