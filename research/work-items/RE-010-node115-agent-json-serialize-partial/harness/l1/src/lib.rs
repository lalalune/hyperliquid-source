#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;

/// 20-byte address with the impl-serde impl_fixed_hash_serde Serialize shape.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct H160(pub [u8; 20]);

impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        hl_l1s_maser_util::serialize_raw(&mut slice, &self.0, serializer)
    }
}

pub mod agent_tracker {
    use super::*;
    pub use hl_l1s_maser_util::Time;
    pub fn filler(x: u64) -> u64 { x }
    #[derive(Serialize)]
    pub struct MainAgent {
        #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
        pub valid_until: Option<Time>,
        #[serde(rename = "a")]
        pub address: H160,
    }

    #[derive(Serialize)]
    pub struct ExtraAgent {
        #[serde(rename = "n", skip_serializing_if = "String::is_empty")]
        pub name: String,
        #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
        pub valid_until: Option<Time>,
        #[serde(rename = "a")]
        pub address: H160,
    }
}
pub use agent_tracker::*;

pub fn anchor_all() {
    let a: MainAgent = MainAgent { valid_until: black_box(None), address: black_box(H160::default()) };
    let x: ExtraAgent = ExtraAgent { name: black_box(String::new()), valid_until: black_box(None), address: black_box(H160::default()) };
    let mut j = Vec::new();
    black_box(serde_json::to_writer_pretty(&mut j, &a).ok());
    black_box(serde_json::to_writer_pretty(&mut j, &x).ok());
    black_box(agent_tracker::filler(black_box(3)));
    black_box(j);
}
