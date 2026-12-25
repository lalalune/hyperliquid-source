//! RE-006 / #3916 probe (project-authored, MIT): pretty JSON writer of the open order
//! tracker per-user value, node #115 0x44851c0.
//!
//! Observed in #115: `e` is a u64 at +0x48 skipped when zero and written first through the
//! shared `serialize_entry::<str, u64>` at 0x4649110; `a` is an IndexMap-backed sequence map
//! at +0 (length word at +0x30) skipped when empty and written through 0x4667d20.
//! Inferred: the field names and order. `PerpData` and the key types are layout stand-ins
//! that only shape the callees, not the compared function.
use serde::Serialize;

pub use seqmap::SeqMap;

pub mod open_orders {
    use super::*;

    pub type User = [u8; 20];

    #[derive(Serialize)]
    #[allow(non_snake_case)]
    pub struct PerpData {
        pub n: [u64; 2],
        pub s: [u64; 2],
        pub P: i64,
        pub p: u64,
        pub l: u64,
    }

    #[derive(Serialize)]
    pub struct UserData {
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub e: u64,
        #[serde(skip_serializing_if = "SeqMap::is_empty")]
        pub a: SeqMap<u64, PerpData>,
    }

    #[derive(Serialize)]
    pub struct OpenOrderTracker {
        pub user_to_data: SeqMap<User, UserData>,
    }
}
pub use open_orders::*;

#[inline(never)]
pub fn write(v: &OpenOrderTracker) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
