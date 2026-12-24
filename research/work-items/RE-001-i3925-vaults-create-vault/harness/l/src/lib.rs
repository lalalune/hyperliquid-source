//! #115 createVault handler, state layout with the dex list at +0x7c0 (0x2bdd3b0 and 0x54a4cb0). Independently authored, MIT.
#![allow(dead_code)]
pub const N: usize = (0x7c0 - 0x90) / 16;
include!("body.rs");
