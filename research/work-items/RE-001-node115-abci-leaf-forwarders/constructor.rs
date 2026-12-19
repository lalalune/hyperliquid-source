#![allow(dead_code)]
// Expose the existing probe's exact return type across a Rust crate boundary.
include!("../RE-001-node115-abci-leaf-constructors/probe.rs");
pub type Root = Node;
