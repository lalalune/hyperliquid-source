//! #115 createVault handler, state layout with the dex list at +0x1330 (0x54a45a0). Independently authored, MIT.
#![allow(dead_code)]
pub const N: usize = (0x1330 - 0x90) / 16;
include!("../../l/src/body.rs");
