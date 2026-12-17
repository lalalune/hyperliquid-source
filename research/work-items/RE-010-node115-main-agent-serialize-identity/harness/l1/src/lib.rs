#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::hint::black_box;

/// 20-byte address with the impl-serde `impl_fixed_hash_serde!` Serialize shape (0x-prefixed lowercase hex string).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct H160(pub [u8; 20]);

impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        serialize_raw(&mut slice, &self.0, serializer)
    }
}

pub fn serialize_raw<S: Serializer>(slice: &mut [u8], bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        serializer.serialize_str("0x")
    } else {
        serializer.serialize_str(hl_l1s_maser_util::to_hex_raw(slice, bytes, false))
    }
}

pub mod agent_tracker {
    use super::*;

    pub use hl_l1s_maser_util::Time;

    #[derive(Serialize)]
    pub struct MainAgent {
        #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
        pub valid_until: Option<Time>,
        #[serde(rename = "a")]
        pub address: H160,
    }
}
pub use agent_tracker::*;

pub fn anchor_all() {
    let a: MainAgent = MainAgent { valid_until: black_box(None), address: black_box(H160::default()) };
    black_box(rmp_serde::to_vec_named(&a).ok());
    let mut buf = Vec::new();
    black_box(rmp_serde::encode::write_named(&mut buf, &a).ok());
    black_box(buf);
    let mut se = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    black_box(a.serialize(&mut se).ok());
    black_box(se.into_inner());
    let t = black_box(Time(NaiveDateTime::MIN));
    let mut b2 = Vec::new();
    black_box(rmp_serde::encode::write_named(&mut b2, &t).ok());
    black_box(rmp_serde::encode::write_named(&mut b2, &(t, t)).ok());
    black_box(rmp_serde::encode::write_named(&mut b2, &vec![t; 3]).ok());
    black_box(b2);
}
