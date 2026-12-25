#![forbid(unsafe_code)]
//! Checked quantity whose overflowing addition alerts, then saturates
//! (defined in `qtys`, at the node 115 source lines).

pub use crate::qtys::{quantity_alert, Qty};
