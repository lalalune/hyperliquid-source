#![forbid(unsafe_code)]
pub use hl_ws_qtys as qtys;
pub mod wr;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);
