#![forbid(unsafe_code)]
//! Stand-ins for the parts of the node that the two functions use. Bodies behind `black_box` are not reconstructed here;
//! their addresses are in build.json.
pub mod dex_registry;
pub mod error;
pub mod l1_map;
pub mod qtys;
pub mod spot;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
